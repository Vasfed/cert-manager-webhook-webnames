package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"net/http"
	"net/url"
	// "github.com/pkg/errors"
	"golang.org/x/net/publicsuffix"

	extapi "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	"k8s.io/client-go/rest"
	// "k8s.io/client-go/kubernetes"

	"github.com/cert-manager/cert-manager/pkg/acme/webhook/apis/acme/v1alpha1"
	"github.com/cert-manager/cert-manager/pkg/acme/webhook/cmd"
)

const (
	solverName         = "webnames"
	defaultAPIEndpoint = "https://www.webnames.ru/scripts/json_domain_zone_manager.pl"
	userAgent          = "cert-manager-webhook-webnames"
)

var GroupName = os.Getenv("GROUP_NAME")
var ApiKey = os.Getenv("WEBNAMES_API_KEY")

func main() {
	if GroupName == "" {
		panic("GROUP_NAME must be specified")
	}

	cmd.RunWebhookServer(GroupName, &customDNSProviderSolver{})
}

// implements the `github.com/cert-manager/cert-manager/pkg/acme/webhook.Solver`
type customDNSProviderSolver struct {
	// client 	   kubernetes.Clientset
	httpClient *http.Client
}

// customDNSProviderConfig is a structure that is used to decode into when
// solving a DNS01 challenge.
// This information is provided by cert-manager, and may be a reference to
// additional configuration that's needed to solve the challenge for this
// particular certificate or issuer.
// This typically includes references to Secret resources containing DNS
// provider credentials, in cases where a 'multi-tenant' DNS solver is being
// created.
// If you do *not* require per-issuer or per-certificate configuration to be
// provided to your webhook, you can skip decoding altogether in favour of
// using CLI flags or similar to provide configuration.
// You should not include sensitive information here. If credentials need to
// be used by your provider here, you should reference a Kubernetes Secret
// resource and fetch these credentials using a Kubernetes clientset.
type customDNSProviderConfig struct {
	// Change the two fields below according to the format of the configuration
	// to be decoded.
	// These fields will be set by users in the
	// `issuer.spec.acme.dns01.providers.webhook.config` field.

	APIEndpoint    string `json:"apiEndpoint,omitempty"`
	DomainOverride string `json:"domain_override,omitempty"`
	// APIKeySecretRef v1alpha1.SecretKeySelector `json:"apiKeySecretRef"`
}

type webnamesRespose struct {
	Result  string `json:"result"`
	// Details string `json:"details,omitempty"` // field has different types, not used -> do not unmarshal
}

// Name is used as the name for this DNS solver when referencing it on the ACME
// Issuer resource.
// This should be unique **within the group name**, i.e. you can have two
// solvers configured with the same Name() **so long as they do not co-exist
// within a single webhook deployment**.
// For example, `cloudflare` may be used as the name of a solver.
func (c *customDNSProviderSolver) Name() string {
	return solverName
}

// Present is responsible for actually presenting the DNS record with the
// DNS provider.
// This method should tolerate being called multiple times with the same value.
// cert-manager itself will later perform a self check to ensure that the
// solver has correctly configured the DNS provider.
func (c *customDNSProviderSolver) Present(ch *v1alpha1.ChallengeRequest) error {
	cfg, err := loadConfig(ch.Config)
	if err != nil {
		return err
	}

	fmt.Printf("Decoded configuration %#v\n", cfg)

	fmt.Printf("Handling request: %#v\n", ch)

	return c.callAPI(cfg, ch.ResolvedFQDN, ch.Key, "add")
}

// CleanUp should delete the relevant TXT record from the DNS provider console.
// If multiple TXT records exist with the same record name (e.g.
// _acme-challenge.example.com) then **only** the record with the same `key`
// value provided on the ChallengeRequest should be cleaned up.
// This is in order to facilitate multiple DNS validations for the same domain
// concurrently.
func (c *customDNSProviderSolver) CleanUp(ch *v1alpha1.ChallengeRequest) error {
	cfg, err := loadConfig(ch.Config)
	if err != nil {
		return err
	}

	return c.callAPI(cfg, ch.ResolvedFQDN, ch.Key, "delete")
}

// Initialize will be called when the webhook first starts.
// This method can be used to instantiate the webhook, i.e. initialising
// connections or warming up caches.
// Typically, the kubeClientConfig parameter is used to build a Kubernetes
// client that can be used to fetch resources from the Kubernetes API, e.g.
// Secret resources containing credentials used to authenticate with DNS
// provider accounts.
// The stopCh can be used to handle early termination of the webhook, in cases
// where a SIGTERM or similar signal is sent to the webhook process.
func (c *customDNSProviderSolver) Initialize(kubeClientConfig *rest.Config, stopCh <-chan struct{}) error {
	// cl, err := kubernetes.NewForConfig(kubeClientConfig)
	// if err != nil {
	// 	return err
	// }

	// c.client = cl

	if c.httpClient == nil {
		c.httpClient = &http.Client{
			Timeout: 30 * time.Second,
			Transport: &http.Transport{
				TLSHandshakeTimeout:   10 * time.Second,
				IdleConnTimeout:       30 * time.Second,
				MaxIdleConns:          10,
				MaxIdleConnsPerHost:   2,
				ResponseHeaderTimeout: 10 * time.Second,
			},
		}
	}

	return nil
}

func loadConfig(cfgJSON *extapi.JSON) (customDNSProviderConfig, error) {
	cfg := customDNSProviderConfig{}
	// handle the 'base case' where no configuration has been provided
	if cfgJSON != nil {
		if err := json.Unmarshal(cfgJSON.Raw, &cfg); err != nil {
			return cfg, fmt.Errorf("error decoding solver config: %v", err)
		}
	}

	if cfg.APIEndpoint == "" {
		cfg.APIEndpoint = defaultAPIEndpoint
	}

	return cfg, nil
}

func (c *customDNSProviderSolver) apiKeyForDomain(domain string) (string, error) {
	return ApiKey, nil
}

func (c *customDNSProviderSolver) prepareRequestParams(cfg customDNSProviderConfig, fqdn, value, action string) (string, error) {
	domain := cfg.DomainOverride
	if domain == "" {
		domain = fqdn
	}

	// normalize
	domain = strings.TrimSuffix(domain, ".")

	targetSLD, err := publicsuffix.EffectiveTLDPlusOne(domain)
	if err != nil {
		return "", err
	}

	targetFqdn := domain
	if targetFqdn == targetSLD {
		// only SLD is overriden, need to take subdomain from challenge
		challengeDomain := strings.TrimSuffix(fqdn, ".")
		// TODO: use ch.ResolvedZone ?
		challengeSLD, err := publicsuffix.EffectiveTLDPlusOne(challengeDomain)
		if err != nil {
			return "", err
		}
		if challengeSLD == challengeDomain {
			return "", fmt.Errorf("Challenge domain is SLD: %s", fqdn)
		}
		challengeSubdomain := strings.TrimSuffix(challengeDomain, "."+challengeSLD)
		targetFqdn = challengeSubdomain + "." + targetSLD
	}

	apiKey, err := c.apiKeyForDomain(targetSLD)
	if err != nil {
		return "", err
	}

	params := url.Values{}
	params.Add("apikey", apiKey)
	params.Add("domain", targetSLD)
	params.Add("type", "TXT")
	params.Add("record", fmt.Sprintf("%s:%s", targetFqdn, value))
	params.Add("action", action)
	return params.Encode(), nil
}

func MaskAPIKey(data string) string {
	v, err := url.ParseQuery(data)
	if err != nil {
		return "~~REDACTED~parse~error~~"
	}
	if v.Has("apikey") {
		v.Set("apikey", "~masked~")
	}
	return v.Encode()
}

func (c *customDNSProviderSolver) callAPI(cfg customDNSProviderConfig, fqdn, value, action string) error {
	params, err := c.prepareRequestParams(cfg, fqdn, value, action)
	if err != nil {
		return err
	}

	req, err := http.NewRequest("POST", cfg.APIEndpoint, strings.NewReader(params))
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	fmt.Printf("Sending req %s with %#v\n", cfg.APIEndpoint, MaskAPIKey(params))

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 400 {
		return fmt.Errorf("API returned %d: %s", resp.StatusCode, string(body))
	}

	// errors are also retuned with 200 :(
	// like 200 OK {"result":"ERROR","details":"zone_manager_unavailable"}
	// success is application/x-json {"details":1,"result":"OK"}

	fmt.Printf("req result code: %d content-type %s body: %s\n", resp.StatusCode, resp.Header.Get("Content-Type"), body)

	respPayload := webnamesRespose{}
	if err := json.Unmarshal(body, &respPayload); err != nil {
		return fmt.Errorf("error decoding api response: %v", err)
	}

	if respPayload.Result != "OK" {
		return fmt.Errorf("api response is not OK: %s", body)
	}

	return nil
}
