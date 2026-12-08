package provider

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"

	"github.com/pushsecurity/terraform-provider-pushsecurity/internal/pushapi"
)

const settingsAddr = "pushsecurity_settings.this"

// TestSettings_lifecycle drives pushsecurity_settings through adoption, an update of
// each attribute, import, a change made in the console, and destroy.
func TestSettings_lifecycle(t *testing.T) {
	stub := offlineTenant(t)
	log := &diagnosticLog{}
	stub.seedSettings([]string{"example.com"}, true)

	const domainsOnly = `
resource "pushsecurity_settings" "this" {
  monitored_domains = ["example.net", "example.com"]
}
`
	const both = `
resource "pushsecurity_settings" "this" {
  monitored_domains   = ["example.net", "example.com"]
  monitor_all_domains = false
}
`

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: log.factories(),
		Steps: []resource.TestStep{
			{
				// Adoption sends what is configured and nothing else, and
				// reads the rest from the tenant.
				Config: domainsOnly,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(settingsAddr, "monitored_domains.#", "2"),
					resource.TestCheckTypeSetElemAttr(settingsAddr, "monitored_domains.*", "example.com"),
					resource.TestCheckTypeSetElemAttr(settingsAddr, "monitored_domains.*", "example.net"),
					resource.TestCheckResourceAttr(settingsAddr, "monitor_all_domains", "true"),
					checkSettingsUpdates(stub,
						map[string]any{"monitoredDomains": []any{"example.com", "example.net"}}),
					checkTenantDomains(stub, "example.com", "example.net"),
					// Nothing the tenant held was dropped.
					checkNotWarned(log, "Monitored domains will be removed"),
				),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
			{
				// Changing the toggle sends the toggle alone: the list is
				// unchanged, so it is not sent again.
				Config: both,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(settingsAddr, "monitor_all_domains", "false"),
					checkSettingsUpdates(stub,
						map[string]any{"monitoredDomains": []any{"example.com", "example.net"}},
						map[string]any{"monitorAllDomains": false}),
					func(*terraform.State) error {
						if stub.monitorAllDomains() {
							return errors.New("the tenant still monitors all domains")
						}
						return nil
					},
				),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
			{
				ResourceName:                         settingsAddr,
				ImportState:                          true,
				ImportStateId:                        "default",
				ImportStateVerify:                    true,
				ImportStateVerifyIdentifierAttribute: "monitor_all_domains",
			},
			{
				// A domain added in the console is not in the configuration,
				// so the apply removes it, and the plan says what that does.
				PreConfig: func() {
					stub.seedSettings([]string{"console.example.org", "example.com", "example.net"}, false)
				},
				Config: both,
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectResourceAction(settingsAddr, plancheck.ResourceActionUpdate),
					},
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
				Check: resource.ComposeAggregateTestCheckFunc(
					checkWarned(log, "Monitored domains will be removed"),
					checkTenantDomains(stub, "example.com", "example.net"),
				),
			},
			{
				// Destroy leaves the settings exactly as they are.
				Config: `# pushsecurity_settings.this removed`,
				Check: resource.ComposeAggregateTestCheckFunc(
					checkWarned(log, "The settings are left as they are"),
					checkTenantDomains(stub, "example.com", "example.net"),
					func(*terraform.State) error {
						if n := len(stub.settingsUpdates()); n != 3 {
							return fmt.Errorf("%d settings updates by the end, want 3: destroy must not send one", n)
						}
						if stub.monitorAllDomains() {
							return errors.New("destroy turned monitor_all_domains back on")
						}
						return nil
					},
				),
			},
		},
	})
}

// TestSettings_adoptionWarnsAboutDomainsItRemoves: a create replaces the
// tenant's list, and its plan shows only the configured one, so the domains
// it drops have to be named some other way.
func TestSettings_adoptionWarnsAboutDomainsItRemoves(t *testing.T) {
	stub := offlineTenant(t)
	log := &diagnosticLog{}
	stub.seedSettings([]string{"example.org", "example.com"}, true)

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: log.factories(),
		Steps: []resource.TestStep{
			{
				Config: `
resource "pushsecurity_settings" "this" {
  monitored_domains = ["example.com"]
}
`,
				Check: resource.ComposeAggregateTestCheckFunc(
					checkWarned(log, "Monitored domains will be removed"),
					checkTenantDomains(stub, "example.com"),
				),
			},
		},
	})
}

// TestSettings_emptyListClearsTheDomains: an empty list is a value, sent as
// [], not a field left out.
func TestSettings_emptyListClearsTheDomains(t *testing.T) {
	stub := offlineTenant(t)
	log := &diagnosticLog{}
	stub.seedSettings([]string{"example.com"}, true)

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: log.factories(),
		Steps: []resource.TestStep{
			{
				Config: `
resource "pushsecurity_settings" "this" {
  monitored_domains = []
}
`,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(settingsAddr, "monitored_domains.#", "0"),
					checkSettingsUpdates(stub, map[string]any{"monitoredDomains": []any{}}),
					checkTenantDomains(stub),
					checkWarned(log, "Monitored domains will be removed"),
				),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
		},
	})
}

// TestSettings_unsetAttributeIsLeftToTheTenant: an attribute that is not
// configured is read, never sent, and a console change to it plans nothing.
func TestSettings_unsetAttributeIsLeftToTheTenant(t *testing.T) {
	stub := offlineTenant(t)
	stub.seedSettings([]string{"example.com"}, true)

	const config = `
resource "pushsecurity_settings" "this" {
  monitor_all_domains = false
}
`
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: config,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(settingsAddr, "monitored_domains.#", "1"),
					resource.TestCheckTypeSetElemAttr(settingsAddr, "monitored_domains.*", "example.com"),
					checkSettingsUpdates(stub, map[string]any{"monitorAllDomains": false}),
				),
			},
			{
				PreConfig: func() {
					stub.seedSettings([]string{"example.com", "example.org"}, false)
				},
				Config:   config,
				PlanOnly: true,
			},
			{
				// The refresh picked the console's domain up, and nothing
				// was sent for it.
				Config: config,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(settingsAddr, "monitored_domains.#", "2"),
					checkSettingsUpdates(stub, map[string]any{"monitorAllDomains": false}),
					checkTenantDomains(stub, "example.com", "example.org"),
				),
			},
		},
	})
}

// TestSettings_rejectedDuringPlan: everything here fails while the
// configuration is validated, before any request is made.
func TestSettings_rejectedDuringPlan(t *testing.T) {
	offlineTenant(t)

	cases := []struct {
		name, config string
		want         *regexp.Regexp
	}{
		{
			name:   "nothing to manage",
			config: `resource "pushsecurity_settings" "this" {}`,
			want:   regexp.MustCompile(`Missing Attribute Configuration`),
		},
		{
			name:   "capitals",
			config: `resource "pushsecurity_settings" "this" { monitored_domains = ["Example.com"] }`,
			want:   regexp.MustCompile(`Write "Example.com" as "example.com"`),
		},
		{
			name:   "wildcard",
			config: `resource "pushsecurity_settings" "this" { monitored_domains = ["*.example.com"] }`,
			want:   regexp.MustCompile(`Invalid monitored domain`),
		},
		{
			name:   "scheme",
			config: `resource "pushsecurity_settings" "this" { monitored_domains = ["https://example.com"] }`,
			want:   regexp.MustCompile(`Invalid monitored domain`),
		},
		{
			name: "too many",
			config: `resource "pushsecurity_settings" "this" {
  monitored_domains = [for i in range(101) : "d${i}.example.com"]
}`,
			want: regexp.MustCompile(`at most 100`),
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resource.UnitTest(t, resource.TestCase{
				ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
				Steps: []resource.TestStep{
					{Config: tc.config, PlanOnly: true, ExpectError: tc.want},
				},
			})
		})
	}
}

// TestSettings_refusalPointsAtTheAttribute: a value the API refuses that the
// plan could not catch fails the apply with the API's reason, attached to the
// attribute that carries it rather than to the resource as a whole, and
// nothing in the tenant changes.
func TestSettings_refusalPointsAtTheAttribute(t *testing.T) {
	stub := offlineTenant(t)
	stub.seedSettings([]string{"example.org"}, true)
	stub.refuseNextSettingsUpdate(map[string]any{
		"monitoredDomains": map[string]any{"0": []string{"Not a domain this tenant may monitor."}},
	})

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{{
			Config: `
resource "pushsecurity_settings" "this" {
  monitored_domains = ["example.com"]
}
`,
			ExpectError: regexp.MustCompile(`(?s)Push API rejected the settings` +
				`.*monitored_domains\s+=\s+\["example.com"\]` +
				`.*monitoredDomains\.0:\s+Not\s+a\s+domain\s+this\s+tenant\s+may\s+monitor`),
		}},
	})
	if got := stub.monitoredDomains(); !sameStrings(got, []string{"example.org"}) {
		t.Errorf("the tenant monitors %q after a refused update, want only example.org", got)
	}
}

// TestValidMonitoredDomain holds the rule to the API's: dot-separated labels
// of letters, digits and hyphens, a letters-only top-level domain of 2 to 15,
// and no public-suffix awareness.
func TestValidMonitoredDomain(t *testing.T) {
	valid := []string{
		"example.com",
		"a.bc",
		"mail.example.co.uk",
		"co.uk",
		"1password.com",
		"123.example.com",
		"my-company.example",
		"xn--bcher-kva.example",
		"EXAMPLE.COM", // case is a separate check
		strings.Repeat("a", 63) + ".com",
		"example.abcdefghijklmno", // a 15-letter top-level domain
	}
	invalid := []string{
		"",
		"example",
		"example.c",
		"example.abcdefghijklmnop", // 16 letters
		"example.123",
		"example.xn--p1ai",
		"-example.com",
		"example-.com",
		"exa_mple.com",
		"*.example.com",
		"example.com.",
		".example.com",
		"example..com",
		"https://example.com",
		"example.com/path",
		"example.com:443",
		" example.com",
		strings.Repeat("a", 64) + ".com",
	}
	for _, d := range valid {
		if !validMonitoredDomain(d) {
			t.Errorf("validMonitoredDomain(%q) = false, want true", d)
		}
	}
	for _, d := range invalid {
		if validMonitoredDomain(d) {
			t.Errorf("validMonitoredDomain(%q) = true, want false", d)
		}
	}
}

// TestAccSettings_roundTrip applies the tenant's own settings back to it. It
// proves the read and write shapes against the real API without changing
// anything: no domain is added or removed, so no account is marked or
// unmarked, and destroy leaves the settings alone.
func TestAccSettings_roundTrip(t *testing.T) {
	if os.Getenv(resource.EnvTfAcc) == "" {
		t.Skipf("acceptance test; set %s to run it", resource.EnvTfAcc)
	}
	testAccPreCheck(t)

	client, err := pushapi.New(os.Getenv(envBaseURL), os.Getenv(envAPIKey))
	if err != nil {
		t.Fatalf("building a client: %v", err)
	}
	before, err := client.GetSettings(context.Background())
	if err != nil {
		t.Fatalf("reading the tenant's settings: %v", err)
	}

	quoted := make([]string, len(before.MonitoredDomains))
	for i, d := range before.MonitoredDomains {
		quoted[i] = fmt.Sprintf("%q", d)
	}
	config := fmt.Sprintf(`
resource "pushsecurity_settings" "this" {
  monitored_domains   = [%s]
  monitor_all_domains = %t
}
`, strings.Join(quoted, ", "), before.MonitorAllDomains)

	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: config,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(settingsAddr, "monitored_domains.#",
						strconv.Itoa(len(before.MonitoredDomains))),
					resource.TestCheckResourceAttr(settingsAddr, "monitor_all_domains",
						strconv.FormatBool(before.MonitorAllDomains)),
				),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
			{
				ResourceName:                         settingsAddr,
				ImportState:                          true,
				ImportStateId:                        "default",
				ImportStateVerify:                    true,
				ImportStateVerifyIdentifierAttribute: "monitor_all_domains",
			},
		},
		CheckDestroy: func(*terraform.State) error {
			after, err := client.GetSettings(context.Background())
			if err != nil {
				return err
			}
			if !sameStrings(before.MonitoredDomains, after.MonitoredDomains) ||
				before.MonitorAllDomains != after.MonitorAllDomains {
				return fmt.Errorf("the settings changed: before %+v, after %+v", before, after)
			}
			return nil
		},
	})
}

// Settings on the stub tenant.

// newTenantSettings is what a new tenant starts with.
func newTenantSettings() map[string]any {
	return map[string]any{
		"monitoredDomains":  []any{},
		"monitorAllDomains": true,
		"branding":          defaultBranding(),
	}
}

// The Push default branding, which a tenant's branding reads as until it is
// changed, and which a setting sent as null goes back to.
const (
	defaultHelpLinkText = "Why am I seeing this?"
	defaultHelpLinkURL  = "https://pushsecurity.com/help/audience/employees/docs/what-is-push/"
)

func defaultBranding() map[string]any {
	return map[string]any{
		"logoId":         nil,
		"borderColor":    "#EE4323",
		"buttonColor":    "#FF9D29",
		"linkColor":      "#02B0E6",
		"helpLinkHidden": false,
		"helpLinkText":   defaultHelpLinkText,
		"helpLinkUrl":    defaultHelpLinkURL,
		"alignment":      "CENTRE",
		"theme":          "DARK",
	}
}

func (s *tenantStub) serveSettings(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, s.settings)

	case http.MethodPatch:
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			invalidInput(w, map[string]any{"_schema": []string{"Invalid input type."}})
			return
		}

		errs := map[string]any{}
		for k := range body {
			if k != "monitoredDomains" && k != "monitorAllDomains" && k != "branding" {
				errs[k] = []string{"Unknown field."}
			}
		}
		rawDomains, hasDomains := body["monitoredDomains"]
		rawAll, hasAll := body["monitorAllDomains"]
		rawBranding, hasBranding := body["branding"]
		if !hasDomains && !hasAll && !hasBranding {
			errs["_schema"] = []string{`At least one of "monitoredDomains", "monitorAllDomains" or "branding" must be provided.`}
		}
		var branding map[string]any
		if hasBranding {
			var brandingErrs map[string]any
			branding, brandingErrs = s.patchBranding(rawBranding)
			if len(brandingErrs) > 0 {
				errs["branding"] = brandingErrs
			}
		}
		var domains []string
		if hasDomains {
			items, ok := rawDomains.([]any)
			switch {
			case !ok:
				errs["monitoredDomains"] = []string{"Not a valid list."}
			case len(items) > pushapi.MaxMonitoredDomains:
				errs["monitoredDomains"] = []string{"Longer than maximum length 100."}
			}
			for _, it := range items {
				d, ok := it.(string)
				if !ok {
					errs["monitoredDomains"] = []string{"Not a valid string."}
					break
				}
				domains = append(domains, d)
			}
		}
		if _, ok := rawAll.(bool); hasAll && !ok {
			errs["monitorAllDomains"] = []string{"Not a valid boolean."}
		}
		if len(errs) == 0 && s.settingsRefusal != nil {
			errs, s.settingsRefusal = s.settingsRefusal, nil
		}
		if len(errs) > 0 {
			invalidInput(w, errs)
			return
		}

		s.settingsPatches = append(s.settingsPatches, body)
		if hasDomains {
			seen := map[string]bool{}
			stored := []any{}
			for _, d := range domains {
				d = strings.ToLower(d)
				if !seen[d] {
					seen[d] = true
					stored = append(stored, d)
				}
			}
			s.settings["monitoredDomains"] = stored
		}
		if hasAll {
			s.settings["monitorAllDomains"] = rawAll
		}
		if hasBranding {
			s.settings["branding"] = branding
		}
		writeJSON(w, http.StatusOK, s.settings)

	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"status": "METHOD_NOT_ALLOWED"})
	}
}

// seedSettings writes the settings straight into the tenant, without
// Terraform: the stand-in for a change made in the console.
func (s *tenantStub) seedSettings(domains []string, monitorAll bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	stored := make([]any, len(domains))
	for i, d := range domains {
		stored[i] = d
	}
	s.settings["monitoredDomains"] = stored
	s.settings["monitorAllDomains"] = monitorAll
}

// seedBranding changes branding settings straight in the tenant, as the
// console would. A nil value is the Push default.
func (s *tenantStub) seedBranding(changes map[string]any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	b := s.brandingLocked()
	for k, v := range changes {
		if v == nil {
			v = defaultBranding()[k]
		}
		b[k] = v
	}
	s.settings["branding"] = formatBranding(b)
}

// branding returns a copy of the tenant's branding.
func (s *tenantStub) branding() map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.brandingLocked()
}

func (s *tenantStub) brandingLocked() map[string]any {
	out := map[string]any{}
	for k, v := range s.settings["branding"].(map[string]any) {
		out[k] = v
	}
	return out
}

// patchBranding applies a PATCH's branding to a copy of the tenant's, the
// way the API does: only the settings sent change, null resets one to the
// Push default, the help link's three settings go together, text is trimmed
// and a URL is stored in a standard form. It returns the field errors the
// API would answer with instead, if any.
func (s *tenantStub) patchBranding(raw any) (map[string]any, map[string]any) {
	sent, ok := raw.(map[string]any)
	if !ok {
		return nil, map[string]any{"_schema": []string{"Invalid input type."}}
	}
	errs := map[string]any{}
	fail := func(k, msg string) { errs[k] = []string{msg} }
	if len(sent) == 0 {
		fail("_schema", "At least one branding property must be provided.")
	}
	helpLink := []string{"helpLinkHidden", "helpLinkText", "helpLinkUrl"}
	sentHelp := 0
	for _, k := range helpLink {
		if _, ok := sent[k]; ok {
			sentHelp++
		}
	}
	if sentHelp > 0 && sentHelp < len(helpLink) {
		for _, k := range helpLink {
			if _, ok := sent[k]; !ok {
				fail(k, "Must be provided with helpLinkHidden, helpLinkText and helpLinkUrl.")
			}
		}
	}
	if hidden, _ := sent["helpLinkHidden"].(bool); hidden {
		for _, k := range []string{"helpLinkText", "helpLinkUrl"} {
			if sent[k] != nil {
				fail(k, "Must be null when the help link is hidden.")
			}
		}
	}

	b := s.brandingLocked()
	for k, v := range sent {
		if _, known := defaultBranding()[k]; !known || k == "logoId" {
			fail(k, "Unknown field.")
			continue
		}
		if v == nil {
			b[k] = defaultBranding()[k]
			continue
		}
		if k == "helpLinkHidden" {
			if _, ok := v.(bool); !ok {
				fail(k, "Not a valid boolean.")
			}
			b[k] = v
			continue
		}
		str, ok := v.(string)
		if !ok {
			fail(k, "Not a valid string.")
			continue
		}
		if strings.TrimSpace(str) == "" {
			fail(k, "Must not be blank. Use null to reset to the Push default.")
			continue
		}
		str = strings.TrimSpace(str)
		switch k {
		case "borderColor", "buttonColor", "linkColor":
			if !regexp.MustCompile(`^#[0-9a-fA-F]{6}$`).MatchString(str) {
				fail(k, "String should match pattern '^#[0-9a-fA-F]{6}$'")
			}
		case "alignment":
			if str != "LEFT" && str != "CENTRE" {
				fail(k, "Input should be 'LEFT' or 'CENTRE'")
			}
		case "theme":
			if str != "LIGHT" && str != "DARK" {
				fail(k, "Input should be 'LIGHT' or 'DARK'")
			}
		case "helpLinkText":
			if len([]rune(str)) > 75 {
				fail(k, "String should have at most 75 characters")
			}
		case "helpLinkUrl":
			u, err := url.Parse(str)
			if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
				fail(k, "URL scheme should be 'https'")
				continue
			}
			// The standard form: a lower-case host, and a path of at least /.
			u.Host = strings.ToLower(u.Host)
			if u.Path == "" {
				u.Path = "/"
			}
			str = u.String()
		}
		b[k] = str
	}
	if len(errs) > 0 {
		return nil, errs
	}
	return formatBranding(b), nil
}

// formatBranding is branding as the API serves it: a hidden help link has no
// text or URL, and a shown one with none shows the defaults.
func formatBranding(b map[string]any) map[string]any {
	if hidden, _ := b["helpLinkHidden"].(bool); hidden {
		b["helpLinkText"], b["helpLinkUrl"] = nil, nil
		return b
	}
	if b["helpLinkText"] == nil {
		b["helpLinkText"] = defaultHelpLinkText
	}
	if b["helpLinkUrl"] == nil {
		b["helpLinkUrl"] = defaultHelpLinkURL
	}
	return b
}

// refuseNextSettingsUpdate makes the next PATCH that would be accepted fail
// validation with these field errors instead: the stand-in for a value the
// API refuses that the provider could not check during plan.
func (s *tenantStub) refuseNextSettingsUpdate(errs map[string]any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.settingsRefusal = errs
}

// monitoredDomains returns the tenant's monitored domains, sorted.
func (s *tenantStub) monitoredDomains() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	items, _ := s.settings["monitoredDomains"].([]any)
	out := make([]string, 0, len(items))
	for _, it := range items {
		out = append(out, it.(string))
	}
	sort.Strings(out)
	return out
}

func (s *tenantStub) monitorAllDomains() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, _ := s.settings["monitorAllDomains"].(bool)
	return v
}

// settingsUpdates returns the body of every accepted PATCH /v1/settings so
// far, in order.
func (s *tenantStub) settingsUpdates() []map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]map[string]any(nil), s.settingsPatches...)
}

// checkSettingsUpdates asserts the bodies of every settings update so far.
func checkSettingsUpdates(stub *tenantStub, want ...map[string]any) resource.TestCheckFunc {
	return func(*terraform.State) error {
		got := stub.settingsUpdates()
		if len(got) == 0 && len(want) == 0 {
			return nil
		}
		if !reflect.DeepEqual(got, want) {
			return fmt.Errorf("settings updates = %v, want %v", got, want)
		}
		return nil
	}
}

// checkTenantDomains asserts the tenant's monitored domains, in any order.
func checkTenantDomains(stub *tenantStub, want ...string) resource.TestCheckFunc {
	return func(*terraform.State) error {
		if got := stub.monitoredDomains(); !sameStrings(got, want) {
			return fmt.Errorf("the tenant monitors %q, want %q", got, want)
		}
		return nil
	}
}

func sameStrings(a, b []string) bool {
	x := append([]string(nil), a...)
	y := append([]string(nil), b...)
	sort.Strings(x)
	sort.Strings(y)
	return len(x) == len(y) && (len(x) == 0 || reflect.DeepEqual(x, y))
}
