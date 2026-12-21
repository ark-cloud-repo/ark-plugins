package scaler

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

const (
	k8sTokenPath = "/var/run/secrets/kubernetes.io/serviceaccount/token"
	k8sCAPath    = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"
	tokenTTL     = 30 * time.Second
)

type KubernetesBackend struct {
	baseURL           string
	tokenProvider     func(forceRefresh bool) (string, error)
	fileToken         bool
	namespace         string
	httpClient        *http.Client
	pollInterval      time.Duration
	eventPollInterval time.Duration
}

func NewInClusterKubernetesBackend(namespace string) (*KubernetesBackend, error) {
	host := strings.TrimSpace(os.Getenv("KUBERNETES_SERVICE_HOST"))
	port := strings.TrimSpace(os.Getenv("KUBERNETES_SERVICE_PORT"))
	if host == "" || port == "" {
		return nil, errors.New("kubernetes in-cluster env not configured")
	}
	return NewInClusterKubernetesBackendWithPaths("https://"+host+":"+port, namespace, k8sTokenPath, k8sCAPath, nil)
}

func NewInClusterKubernetesBackendWithPaths(baseURL, namespace, tokenPath, caPath string, httpClient *http.Client) (*KubernetesBackend, error) {
	if _, err := os.ReadFile(tokenPath); err != nil {
		return nil, fmt.Errorf("read service account token: %w", err)
	}
	if httpClient == nil {
		caBytes, err := os.ReadFile(caPath)
		if err != nil {
			return nil, fmt.Errorf("read service account ca: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caBytes) {
			return nil, errors.New("parse service account ca bundle failed")
		}
		tr := &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
		}
		httpClient = &http.Client{Transport: tr, Timeout: 20 * time.Second}
	}
	if strings.TrimSpace(namespace) == "" {
		namespace = "ark-plugins"
	}
	var mu sync.Mutex
	var cachedToken string
	var loadedAt time.Time
	provider := func(forceRefresh bool) (string, error) {
		mu.Lock()
		defer mu.Unlock()
		if !forceRefresh && cachedToken != "" && time.Since(loadedAt) < tokenTTL {
			return cachedToken, nil
		}
		b, err := os.ReadFile(tokenPath)
		if err != nil {
			return "", fmt.Errorf("read service account token: %w", err)
		}
		tok := strings.TrimSpace(string(b))
		if tok == "" {
			return "", errors.New("service account token file is empty")
		}
		cachedToken = tok
		loadedAt = time.Now()
		return tok, nil
	}
	return &KubernetesBackend{
		baseURL:           strings.TrimRight(baseURL, "/"),
		tokenProvider:     provider,
		fileToken:         true,
		namespace:         strings.TrimSpace(namespace),
		httpClient:        httpClient,
		pollInterval:      250 * time.Millisecond,
		eventPollInterval: 2 * time.Second,
	}, nil
}

func NewKubernetesBackend(baseURL, token, namespace string, httpClient *http.Client) *KubernetesBackend {
	if strings.TrimSpace(namespace) == "" {
		namespace = "ark-plugins"
	}
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 20 * time.Second}
	}
	trimmed := strings.TrimSpace(token)
	return &KubernetesBackend{
		baseURL:           strings.TrimRight(baseURL, "/"),
		tokenProvider:     func(bool) (string, error) { return trimmed, nil },
		fileToken:         false,
		namespace:         strings.TrimSpace(namespace),
		httpClient:        httpClient,
		pollInterval:      250 * time.Millisecond,
		eventPollInterval: 2 * time.Second,
	}
}

func (k *KubernetesBackend) SetPollInterval(d time.Duration) {
	if d > 0 {
		k.pollInterval = d
	}
}

func (k *KubernetesBackend) SetEventPollInterval(d time.Duration) {
	if d > 0 {
		k.eventPollInterval = d
	}
}

func (k *KubernetesBackend) doJSON(ctx context.Context, method, path, contentType string, body any, out any) (int, []byte, error) {
	var raw []byte
	if body != nil {
		var err error
		raw, err = json.Marshal(body)
		if err != nil {
			return 0, nil, err
		}
	}
	tok := ""
	if k.tokenProvider != nil {
		var err error
		tok, err = k.tokenProvider(false)
		if err != nil {
			return 0, nil, err
		}
	}
	for attempt := 0; attempt < 2; attempt++ {
		var reader io.Reader
		if body != nil {
			reader = bytes.NewReader(raw)
		}
		req, err := http.NewRequestWithContext(ctx, method, k.baseURL+path, reader)
		if err != nil {
			return 0, nil, err
		}
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		} else if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := k.httpClient.Do(req)
		if err != nil {
			return 0, nil, err
		}
		respBytes, readErr := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
		_ = resp.Body.Close()
		if readErr != nil {
			return resp.StatusCode, nil, readErr
		}
		if resp.StatusCode == http.StatusUnauthorized && k.fileToken && attempt == 0 {
			nextTok, refreshErr := k.tokenProvider(true)
			if refreshErr == nil && nextTok != "" && nextTok != tok {
				tok = nextTok
				continue
			}
		}
		if resp.StatusCode >= 200 && resp.StatusCode < 300 && out != nil && len(bytes.TrimSpace(respBytes)) > 0 {
			if err := json.Unmarshal(respBytes, out); err != nil {
				return resp.StatusCode, respBytes, err
			}
		}
		return resp.StatusCode, respBytes, nil
	}
	return http.StatusUnauthorized, nil, nil
}

func (k *KubernetesBackend) EnsureFunction(ctx context.Context, spec FunctionSpec) (string, error) {
	rcPath := "/apis/node.k8s.io/v1/runtimeclasses/" + url.PathEscape(spec.RuntimeClass)
	var rcObj struct {
		Handler string `json:"handler"`
	}
	code, _, err := k.doJSON(ctx, http.MethodGet, rcPath, "", nil, &rcObj)
	if err != nil {
		return "", err
	}
	if code == http.StatusNotFound {
		return "", fmt.Errorf("%w: runtimeclass %s missing", ErrKataRuntimeUnavailable, spec.RuntimeClass)
	}
	if code < 200 || code >= 300 {
		return "", fmt.Errorf("read runtimeclass %s failed: status %d", spec.RuntimeClass, code)
	}
	resolvedHandler := strings.TrimSpace(rcObj.Handler)
	if resolvedHandler == "" {
		resolvedHandler = ResolveRuntimeHandler(spec.RuntimeClass)
	}

	envList := make([]map[string]any, 0, len(spec.Env))
	for name, val := range spec.Env {
		envList = append(envList, map[string]any{"name": name, "value": val})
	}
	afnPath := fmt.Sprintf("/apis/faas.ark.cloudos.io/v1alpha1/namespaces/%s/arkfunctions/%s", k.namespace, url.PathEscape(spec.Name))
	afnColl := fmt.Sprintf("/apis/faas.ark.cloudos.io/v1alpha1/namespaces/%s/arkfunctions", k.namespace)
	afnBody := map[string]any{
		"apiVersion": "faas.ark.cloudos.io/v1alpha1",
		"kind":       "ArkFunction",
		"metadata": map[string]any{
			"name":      spec.Name,
			"namespace": k.namespace,
		},
		"spec": map[string]any{
			"image":            spec.Image,
			"runtimeClassName": spec.RuntimeClass,
			"idleTTLSeconds":   int64(spec.IdleTTL.Seconds()),
			"maxConcurrency":   spec.MaxConcurrency,
			"minReplicas":      0,
			"maxReplicas":      1,
			"env":              envList,
		},
	}
	var afnResp struct {
		Metadata struct {
			UID string `json:"uid"`
		} `json:"metadata"`
	}
	getCode, _, getErr := k.doJSON(ctx, http.MethodGet, afnPath, "", nil, &afnResp)
	if getErr != nil {
		return "", getErr
	}
	if getCode == http.StatusNotFound {
		cCode, raw, cErr := k.doJSON(ctx, http.MethodPost, afnColl, "application/json", afnBody, &afnResp)
		if cErr != nil || cCode < 200 || cCode >= 300 {
			return "", fmt.Errorf("create arkfunction %s failed (%d): %v %s", spec.Name, cCode, cErr, string(raw))
		}
	} else if getCode >= 200 && getCode < 300 {
		pCode, raw, pErr := k.doJSON(ctx, http.MethodPatch, afnPath, "application/merge-patch+json", map[string]any{"spec": afnBody["spec"]}, &afnResp)
		if pErr != nil || pCode < 200 || pCode >= 300 {
			return "", fmt.Errorf("patch arkfunction %s failed (%d): %v %s", spec.Name, pCode, pErr, string(raw))
		}
	} else {
		return "", fmt.Errorf("get arkfunction %s failed: status %d", spec.Name, getCode)
	}

	ownerRefs := []map[string]any{}
	if afnResp.Metadata.UID != "" {
		ownerRefs = append(ownerRefs, map[string]any{
			"apiVersion": "faas.ark.cloudos.io/v1alpha1",
			"kind":       "ArkFunction",
			"name":       spec.Name,
			"uid":        afnResp.Metadata.UID,
			"controller": true,
		})
	}
	fnLabels := map[string]string{
		"faas.ark.cloudos.io/managed":  "true",
		"faas.ark.cloudos.io/function": spec.Name,
	}

	svcName := "fn-" + spec.Name
	svcPath := fmt.Sprintf("/api/v1/namespaces/%s/services/%s", k.namespace, url.PathEscape(svcName))
	svcColl := fmt.Sprintf("/api/v1/namespaces/%s/services", k.namespace)
	svcBody := map[string]any{
		"apiVersion": "v1",
		"kind":       "Service",
		"metadata": map[string]any{
			"name":            svcName,
			"namespace":       k.namespace,
			"labels":          fnLabels,
			"ownerReferences": ownerRefs,
		},
		"spec": map[string]any{
			"selector": fnLabels,
			"ports": []map[string]any{
				{"name": "http", "port": 8080, "targetPort": 8080, "protocol": "TCP"},
			},
		},
	}
	sCode, _, sErr := k.doJSON(ctx, http.MethodGet, svcPath, "", nil, nil)
	if sErr != nil {
		return "", sErr
	}
	if sCode == http.StatusNotFound {
		cCode, raw, cErr := k.doJSON(ctx, http.MethodPost, svcColl, "application/json", svcBody, nil)
		if cErr != nil || cCode < 200 || cCode >= 300 {
			return "", fmt.Errorf("create service %s failed (%d): %v %s", svcName, cCode, cErr, string(raw))
		}
	}

	depPath := fmt.Sprintf("/apis/apps/v1/namespaces/%s/deployments/%s", k.namespace, url.PathEscape(svcName))
	depColl := fmt.Sprintf("/apis/apps/v1/namespaces/%s/deployments", k.namespace)
	image := strings.TrimSpace(spec.Image)
	if image == "" {
		image = "ghcr.io/ark-cloud-repo/faas-echo:latest"
	}
	depTemplate := map[string]any{
		"metadata": map[string]any{"labels": fnLabels},
		"spec": map[string]any{
			"runtimeClassName":             spec.RuntimeClass,
			"automountServiceAccountToken": false,
			"containers": []map[string]any{
				{
					"name":  "function",
					"image": image,
					"env":   envList,
					"ports": []map[string]any{{"containerPort": 8080, "name": "http"}},
					"securityContext": map[string]any{
						"runAsNonRoot":             true,
						"runAsUser":                65532,
						"allowPrivilegeEscalation": false,
						"capabilities":             map[string]any{"drop": []string{"ALL"}},
					},
					"resources": map[string]any{
						"requests": map[string]string{"cpu": "25m", "memory": "64Mi"},
						"limits":   map[string]string{"cpu": "500m", "memory": "256Mi"},
					},
				},
			},
		},
	}
	dCode, _, dErr := k.doJSON(ctx, http.MethodGet, depPath, "", nil, nil)
	if dErr != nil {
		return "", dErr
	}
	if dCode == http.StatusNotFound {
		depBody := map[string]any{
			"apiVersion": "apps/v1",
			"kind":       "Deployment",
			"metadata": map[string]any{
				"name":            svcName,
				"namespace":       k.namespace,
				"labels":          fnLabels,
				"ownerReferences": ownerRefs,
			},
			"spec": map[string]any{
				"replicas": 0,
				"selector": map[string]any{"matchLabels": fnLabels},
				"template": depTemplate,
			},
		}
		cCode, raw, cErr := k.doJSON(ctx, http.MethodPost, depColl, "application/json", depBody, nil)
		if cErr != nil || cCode < 200 || cCode >= 300 {
			return "", fmt.Errorf("create deployment %s failed (%d): %v %s", svcName, cCode, cErr, string(raw))
		}
	} else if dCode >= 200 && dCode < 300 {
		pCode, raw, pErr := k.doJSON(ctx, http.MethodPatch, depPath, "application/merge-patch+json", map[string]any{"spec": map[string]any{"template": depTemplate}}, nil)
		if pErr != nil || pCode < 200 || pCode >= 300 {
			return "", fmt.Errorf("patch deployment %s failed (%d): %v %s", svcName, pCode, pErr, string(raw))
		}
	} else {
		return "", fmt.Errorf("get deployment %s failed: status %d", svcName, dCode)
	}

	return resolvedHandler, nil
}

func (k *KubernetesBackend) scaleDeployment(ctx context.Context, name string, replicas int) error {
	scalePath := fmt.Sprintf("/apis/apps/v1/namespaces/%s/deployments/fn-%s/scale", k.namespace, url.PathEscape(name))
	patch := map[string]any{"spec": map[string]any{"replicas": replicas}}
	code, raw, err := k.doJSON(ctx, http.MethodPatch, scalePath, "application/merge-patch+json", patch, nil)
	if err != nil {
		return err
	}
	if code < 200 || code >= 300 {
		return fmt.Errorf("scale deployment fn-%s to %d failed (%d): %s", name, replicas, code, string(raw))
	}
	return nil
}

func (k *KubernetesBackend) patchStatus(ctx context.Context, name string, phase string, replicas int, endpoint, detail string) {
	stPath := fmt.Sprintf("/apis/faas.ark.cloudos.io/v1alpha1/namespaces/%s/arkfunctions/%s/status", k.namespace, url.PathEscape(name))
	body := map[string]any{
		"status": map[string]any{
			"phase":        phase,
			"replicas":     replicas,
			"endpoint":     endpoint,
			"statusDetail": detail,
		},
	}
	_, _, _ = k.doJSON(ctx, http.MethodPatch, stPath, "application/merge-patch+json", body, nil)
}

func (k *KubernetesBackend) Start(ctx context.Context, spec FunctionSpec) (string, error) {
	if err := k.scaleDeployment(ctx, spec.Name, 1); err != nil {
		return "", err
	}
	endpoint := fmt.Sprintf("http://fn-%s.%s.svc.cluster.local:8080", spec.Name, k.namespace)

	eventCheckAt := make(map[string]time.Time)
	for {
		podReady, fatalErr, err := k.checkFunctionPodReadyWithThrottle(ctx, spec.Name, eventCheckAt)
		if err != nil {
			k.rollbackScale(spec.Name, err.Error())
			return "", err
		}
		if fatalErr != nil {
			k.rollbackScale(spec.Name, fatalErr.Error())
			return "", fatalErr
		}
		if podReady {
			epReady, epErr := k.checkEndpointSliceReady(ctx, spec.Name)
			if epErr != nil {
				k.rollbackScale(spec.Name, epErr.Error())
				return "", epErr
			}
			if epReady {
				k.patchStatus(ctx, spec.Name, PhaseReady, 1, endpoint, "")
				return endpoint, nil
			}
		}

		select {
		case <-ctx.Done():
			k.rollbackScale(spec.Name, ctx.Err().Error())
			return "", ctx.Err()
		case <-time.After(k.pollInterval):
		}
	}
}

func (k *KubernetesBackend) rollbackScale(name, detail string) {
	rbCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = k.scaleDeployment(rbCtx, name, 0)
	k.patchStatus(rbCtx, name, PhaseDegraded, 0, "", detail)
}

func (k *KubernetesBackend) checkFunctionPodReady(ctx context.Context, name string) (bool, error, error) {
	return k.checkFunctionPodReadyWithThrottle(ctx, name, nil)
}

func isKataRuntimeUnavailableMessage(raw string) bool {
	msg := strings.ToLower(raw)
	if strings.Contains(msg, "no runtime for") || strings.Contains(msg, "unknown runtime handler") || strings.Contains(msg, "/dev/kvm") {
		return true
	}
	if strings.Contains(msg, "runtime handler") &&
		(strings.Contains(msg, "not found") ||
			strings.Contains(msg, "not configured") ||
			strings.Contains(msg, "invalid") ||
			strings.Contains(msg, "unsupported") ||
			strings.Contains(msg, "failed")) {
		return true
	}
	if strings.Contains(msg, "kvm") &&
		(strings.Contains(msg, "unavailable") ||
			strings.Contains(msg, "not supported") ||
			strings.Contains(msg, "no such file") ||
			strings.Contains(msg, "permission denied") ||
			strings.Contains(msg, "virtualization")) {
		return true
	}
	return false
}

func sanitizedKataRuntimeErr() error {
	return fmt.Errorf("%w: kata runtime handler or /dev/kvm unavailable on node", ErrKataRuntimeUnavailable)
}

func (k *KubernetesBackend) checkFunctionPodReadyWithThrottle(ctx context.Context, name string, eventCheckAt map[string]time.Time) (bool, error, error) {
	selector := url.QueryEscape("faas.ark.cloudos.io/function=" + name)
	podPath := fmt.Sprintf("/api/v1/namespaces/%s/pods?labelSelector=%s", k.namespace, selector)
	var list struct {
		Items []struct {
			Metadata struct {
				Name              string `json:"name"`
				UID               string `json:"uid"`
				DeletionTimestamp string `json:"deletionTimestamp"`
			} `json:"metadata"`
			Status struct {
				Conditions []struct {
					Type    string `json:"type"`
					Status  string `json:"status"`
					Message string `json:"message"`
				} `json:"conditions"`
				ContainerStatuses []struct {
					State struct {
						Waiting struct {
							Reason  string `json:"reason"`
							Message string `json:"message"`
						} `json:"waiting"`
					} `json:"state"`
				} `json:"containerStatuses"`
			} `json:"status"`
		} `json:"items"`
	}
	code, _, err := k.doJSON(ctx, http.MethodGet, podPath, "", nil, &list)
	if err != nil {
		return false, nil, err
	}
	if code < 200 || code >= 300 {
		return false, nil, fmt.Errorf("list pods for %s failed: status %d", name, code)
	}
	interval := k.eventPollInterval
	if interval <= 0 {
		interval = 2 * time.Second
	}
	for _, pod := range list.Items {
		if pod.Metadata.DeletionTimestamp != "" {
			continue
		}
		for _, cs := range pod.Status.ContainerStatuses {
			if isKataRuntimeUnavailableMessage(cs.State.Waiting.Message) {
				return false, sanitizedKataRuntimeErr(), nil
			}
		}
		for _, cond := range pod.Status.Conditions {
			if cond.Type == "Ready" && cond.Status == "True" {
				return true, nil, nil
			}
			if isKataRuntimeUnavailableMessage(cond.Message) {
				return false, sanitizedKataRuntimeErr(), nil
			}
		}
		if pod.Metadata.Name != "" && pod.Metadata.UID != "" {
			if eventCheckAt != nil {
				if last, ok := eventCheckAt[pod.Metadata.UID]; ok && time.Since(last) < interval {
					continue
				}
				eventCheckAt[pod.Metadata.UID] = time.Now()
			}
			if fatalErr := k.checkPodRuntimeEvents(ctx, pod.Metadata.Name, pod.Metadata.UID); fatalErr != nil {
				return false, fatalErr, nil
			}
		}
	}
	return false, nil, nil
}

func (k *KubernetesBackend) checkPodRuntimeEvents(ctx context.Context, podName, podUID string) error {
	if strings.TrimSpace(podName) == "" || strings.TrimSpace(podUID) == "" {
		return nil
	}
	fieldSel := url.QueryEscape(fmt.Sprintf("involvedObject.name=%s,involvedObject.uid=%s,reason=FailedCreatePodSandBox", podName, podUID))
	evPath := fmt.Sprintf("/api/v1/namespaces/%s/events?fieldSelector=%s", k.namespace, fieldSel)
	var evList struct {
		Items []struct {
			InvolvedObject struct {
				UID string `json:"uid"`
			} `json:"involvedObject"`
			Reason  string `json:"reason"`
			Message string `json:"message"`
		} `json:"items"`
	}
	code, _, err := k.doJSON(ctx, http.MethodGet, evPath, "", nil, &evList)
	if err != nil || code < 200 || code >= 300 {
		return nil
	}
	for _, ev := range evList.Items {
		if !strings.EqualFold(ev.Reason, "FailedCreatePodSandBox") {
			continue
		}
		if ev.InvolvedObject.UID != "" && ev.InvolvedObject.UID != podUID {
			continue
		}
		if isKataRuntimeUnavailableMessage(ev.Message) {
			return sanitizedKataRuntimeErr()
		}
	}
	return nil
}

func (k *KubernetesBackend) checkEndpointSliceReady(ctx context.Context, name string) (bool, error) {
	selector := url.QueryEscape("kubernetes.io/service-name=fn-" + name)
	slicePath := fmt.Sprintf("/apis/discovery.k8s.io/v1/namespaces/%s/endpointslices?labelSelector=%s", k.namespace, selector)
	var list struct {
		Items []struct {
			Endpoints []struct {
				Addresses  []string `json:"addresses"`
				Conditions struct {
					Ready bool `json:"ready"`
				} `json:"conditions"`
			} `json:"endpoints"`
		} `json:"items"`
	}
	code, _, err := k.doJSON(ctx, http.MethodGet, slicePath, "", nil, &list)
	if err != nil {
		return false, err
	}
	if code < 200 || code >= 300 {
		return false, fmt.Errorf("list endpointslices for %s failed: status %d", name, code)
	}
	for _, item := range list.Items {
		for _, ep := range item.Endpoints {
			if ep.Conditions.Ready && len(ep.Addresses) > 0 {
				return true, nil
			}
		}
	}
	return false, nil
}

func (k *KubernetesBackend) Stop(ctx context.Context, name string) error {
	if err := k.scaleDeployment(ctx, name, 0); err != nil {
		return err
	}
	k.patchStatus(ctx, name, PhaseScaledToZero, 0, "", "")
	return nil
}

func (k *KubernetesBackend) DeleteFunction(ctx context.Context, name string) error {
	paths := []string{
		fmt.Sprintf("/apis/faas.ark.cloudos.io/v1alpha1/namespaces/%s/arkfunctions/%s", k.namespace, url.PathEscape(name)),
		fmt.Sprintf("/apis/apps/v1/namespaces/%s/deployments/fn-%s", k.namespace, url.PathEscape(name)),
		fmt.Sprintf("/api/v1/namespaces/%s/services/fn-%s", k.namespace, url.PathEscape(name)),
	}
	for _, p := range paths {
		code, raw, err := k.doJSON(ctx, http.MethodDelete, p, "", nil, nil)
		if err != nil {
			return err
		}
		if code != http.StatusNotFound && (code < 200 || code >= 300) {
			return fmt.Errorf("delete %s failed (%d): %s", p, code, string(raw))
		}
	}
	return nil
}

func (k *KubernetesBackend) Rehydrate(ctx context.Context) ([]RehydratedFunction, error) {
	afnColl := fmt.Sprintf("/apis/faas.ark.cloudos.io/v1alpha1/namespaces/%s/arkfunctions", k.namespace)
	var afnList struct {
		Items []struct {
			Metadata struct {
				Name              string    `json:"name"`
				CreationTimestamp time.Time `json:"creationTimestamp"`
			} `json:"metadata"`
			Spec struct {
				Image            string `json:"image"`
				RuntimeClassName string `json:"runtimeClassName"`
				IdleTTLSeconds   int64  `json:"idleTTLSeconds"`
				MaxConcurrency   int    `json:"maxConcurrency"`
				Env              []struct {
					Name  string `json:"name"`
					Value string `json:"value"`
				} `json:"env"`
			} `json:"spec"`
		} `json:"items"`
	}
	code, _, err := k.doJSON(ctx, http.MethodGet, afnColl, "", nil, &afnList)
	if err != nil {
		return nil, err
	}
	if code < 200 || code >= 300 {
		return nil, fmt.Errorf("list arkfunctions failed: status %d", code)
	}

	depColl := fmt.Sprintf("/apis/apps/v1/namespaces/%s/deployments", k.namespace)
	var depList struct {
		Items []struct {
			Metadata struct {
				Name string `json:"name"`
			} `json:"metadata"`
			Spec struct {
				Replicas int `json:"replicas"`
			} `json:"spec"`
			Status struct {
				ReadyReplicas int `json:"readyReplicas"`
			} `json:"status"`
		} `json:"items"`
	}
	depDesired := make(map[string]int)
	depReady := make(map[string]int)
	if dCode, _, dErr := k.doJSON(ctx, http.MethodGet, depColl, "", nil, &depList); dErr == nil && dCode >= 200 && dCode < 300 {
		for _, d := range depList.Items {
			depDesired[d.Metadata.Name] = d.Spec.Replicas
			depReady[d.Metadata.Name] = d.Status.ReadyReplicas
		}
	}

	out := make([]RehydratedFunction, 0, len(afnList.Items))
	for _, item := range afnList.Items {
		envMap := make(map[string]string, len(item.Spec.Env))
		for _, e := range item.Spec.Env {
			envMap[e.Name] = e.Value
		}
		depName := "fn-" + item.Metadata.Name
		desired := depDesired[depName]
		ready := depReady[depName]
		reps := 0
		endpoint := ""
		needsCleanup := false
		if desired > 0 {
			podReady, _, pErr := k.checkFunctionPodReady(ctx, item.Metadata.Name)
			epReady, eErr := k.checkEndpointSliceReady(ctx, item.Metadata.Name)
			if pErr == nil && eErr == nil && ready > 0 && podReady && epReady {
				reps = 1
				endpoint = fmt.Sprintf("http://fn-%s.%s.svc.cluster.local:8080", item.Metadata.Name, k.namespace)
			} else {
				needsCleanup = true
			}
		}
		out = append(out, RehydratedFunction{
			Spec: FunctionSpec{
				Name:           item.Metadata.Name,
				Image:          item.Spec.Image,
				RuntimeClass:   item.Spec.RuntimeClassName,
				IdleTTL:        time.Duration(item.Spec.IdleTTLSeconds) * time.Second,
				MaxConcurrency: item.Spec.MaxConcurrency,
				Env:            envMap,
			},
			ResolvedHandler: ResolveRuntimeHandler(item.Spec.RuntimeClassName),
			Replicas:        reps,
			DesiredReplicas: desired,
			NeedsCleanup:    needsCleanup,
			Endpoint:        endpoint,
			CreatedAt:       item.Metadata.CreationTimestamp,
		})
	}
	return out, nil
}

func (k *KubernetesBackend) Invoke(ctx context.Context, endpoint string, body []byte) ([]byte, int, error) {
	httpBackend := &HTTPBackend{}
	return httpBackend.Invoke(ctx, endpoint, body)
}
