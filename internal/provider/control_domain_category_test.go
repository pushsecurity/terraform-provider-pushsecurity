package provider

import (
	"fmt"
	"regexp"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"

	"github.com/pushsecurity/terraform-provider-pushsecurity/internal/provider/controlspec"
)

const domainCategoryResource = "pushsecurity_domain_category_blocking.test"

// TestDomainCategoryBlocking_createDetectionsFollowsTheMode covers the one
// field whose server default depends on the mode. Left out, create_detections
// plans as false for MONITOR, WARN and BLOCK, and as null for OFF, where the
// API refuses it, as the stub does. A static default would plan false for OFF
// and the apply would fail.
//
// The default is worked out from each rule's own mode, so it follows a mode
// change, and a rule inserted ahead of another does not take the value of the
// rule whose position it takes.
func TestDomainCategoryBlocking_createDetectionsFollowsTheMode(t *testing.T) {
	offlineTenant(t)
	spec := controlspec.DomainCategoryBlocking
	gambling := map[string]any{"domainCategories": map[string]any{"matches": []any{"24"}}, "profileScope": map[string]any{"matches": []any{"ALL"}}}
	storedOff := func(key string) map[string]any {
		return map[string]any{"name": key, "enabled": true, "mode": "OFF", "criteria": gambling}
	}
	storedMonitor := func(key string) map[string]any {
		return map[string]any{
			"name": key, "enabled": true, "mode": "MONITOR", "createDetections": false,
			"criteria": gambling,
		}
	}

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             checkStoredRules(spec),
		Steps: []resource.TestStep{
			{
				Config: domainCategoryRules(domainCategoryRule("first", "OFF"), domainCategoryRule("second", "MONITOR")),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckNoResourceAttr(domainCategoryResource, "rules.0.create_detections"),
					resource.TestCheckResourceAttr(domainCategoryResource, "rules.1.create_detections", "false"),
					checkStoredRules(spec, storedOff("first"), storedMonitor("second")),
				),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
			{
				// The modes swap, and the default goes with them.
				Config: domainCategoryRules(domainCategoryRule("first", "MONITOR"), domainCategoryRule("second", "OFF")),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(domainCategoryResource, "rules.0.create_detections", "false"),
					resource.TestCheckNoResourceAttr(domainCategoryResource, "rules.1.create_detections"),
					checkStoredRules(spec, storedMonitor("first"), storedOff("second")),
				),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
			{
				// An OFF rule takes the first position, which state had for a
				// MONITOR rule holding false.
				Config: domainCategoryRules(
					domainCategoryRule("inserted", "OFF"),
					domainCategoryRule("first", "MONITOR"),
					domainCategoryRule("second", "OFF"),
				),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckNoResourceAttr(domainCategoryResource, "rules.0.create_detections"),
					resource.TestCheckResourceAttr(domainCategoryResource, "rules.1.create_detections", "false"),
					checkStoredRules(spec, storedOff("inserted"), storedMonitor("first"), storedOff("second")),
				),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
			{
				// Set explicitly, the configured value is what plans.
				Config: domainCategoryRules(`{
      key               = "detect"
      name              = "detect"
      enabled           = true
      mode              = "BLOCK"
      title             = "Blocked"
      subtext           = "This site is blocked by your organization's browsing policy."
      create_detections = true
      severity          = "HIGH"
      url_granularity   = "DOMAIN"
      ignored_domains   = ["b.example.com", "*.a.example.com"]
      criteria          = { domain_categories = { matches = ["87", "24"] } }
    }`),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(domainCategoryResource, "rules.0.create_detections", "true"),
					resource.TestCheckResourceAttr(domainCategoryResource, "rules.0.ignored_domains.#", "2"),
					checkStoredRules(spec, map[string]any{
						"name": "detect", "enabled": true, "mode": "BLOCK",
						"title":            "Blocked",
						"subtext":          "This site is blocked by your organization's browsing policy.",
						"createDetections": true, "severity": "HIGH", "urlGranularity": "DOMAIN",
						"ignoredDomains": []any{"*.a.example.com", "b.example.com"},
						"criteria": map[string]any{
							"domainCategories": map[string]any{"matches": []any{"24", "87"}},
							"profileScope":     map[string]any{"matches": []any{"ALL"}},
						},
					}),
				),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
			{
				ResourceName:                         domainCategoryResource,
				ImportState:                          true,
				ImportStateVerify:                    true,
				ImportStateVerifyIgnore:              []string{"rules.0.key"},
				ImportStateVerifyIdentifierAttribute: "rules.#",
			},
		},
	})
}

// TestDomainCategoryBlocking_rejectedDuringPlan pins the checks that keep a
// configuration the API would refuse from reaching the apply.
func TestDomainCategoryBlocking_rejectedDuringPlan(t *testing.T) {
	offlineTenant(t)
	for _, tc := range []struct {
		name, config string
		want         string
	}{
		{
			"severity without detections",
			domainCategoryRules(domainCategoryRule("r", "MONITOR", `severity = "LOW"`)),
			"must not be set unless `create_detections` is true",
		},
		{
			"detections without severity",
			domainCategoryRules(domainCategoryRule("r", "MONITOR", `create_detections = true`)),
			"is required when `create_detections` is true",
		},
		{
			"detections false for OFF",
			domainCategoryRules(domainCategoryRule("r", "OFF", `create_detections = false`)),
			"must not be set for mode OFF",
		},
		{
			"ignored domains for OFF",
			domainCategoryRules(domainCategoryRule("r", "OFF", `ignored_domains = ["example.com"]`)),
			"must not be set for mode OFF",
		},
		{
			"an empty set of ignored domains",
			domainCategoryRules(domainCategoryRule("r", "MONITOR", `ignored_domains = []`)),
			"at least 1",
		},
		{
			"an ignored domain that is not a pattern",
			domainCategoryRules(domainCategoryRule("r", "MONITOR", `ignored_domains = ["*example.com"]`)),
			"Not a domain pattern the Push API accepts",
		},
		{
			"a category with a leading zero",
			`resource "pushsecurity_domain_category_blocking" "test" {
  rules = [{
    name     = "r"
    enabled  = true
    mode     = "MONITOR"
    criteria = { domain_categories = { matches = ["024"] } }
  }]
}`,
			"Not a domain category identifier",
		},
		{
			"control-wide domains that differ only in case",
			`resource "pushsecurity_domain_category_blocking" "test" {
  globals = { ignored_domains = ["Example.com", "example.com"] }
  rules   = []
}`,
			"Entries differ only in case",
		},
		{
			"a warning without its button",
			domainCategoryRules(domainCategoryRule("r", "WARN",
				`title = "Careful"`, `subtext = "Think twice."`, `display_frequency = "ONCE_PER_TAB"`)),
			"`button_text` is required for mode WARN",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resource.UnitTest(t, resource.TestCase{
				ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
				Steps: []resource.TestStep{{
					Config:      tc.config,
					PlanOnly:    true,
					ExpectError: regexp.MustCompile(regexp.QuoteMeta(tc.want)),
				}},
			})
		})
	}
}

// TestDomainCategoryBlocking_adoptsAnEmptyIgnoredDomainsList: the API stores
// and returns an empty list of ignored domains as sent, and a rule written
// without one holds none. The two mean the same, so both read as null, and
// configuration that leaves the attribute out adopts the rule with an empty
// plan.
func TestDomainCategoryBlocking_adoptsAnEmptyIgnoredDomainsList(t *testing.T) {
	stub := offlineTenant(t)
	// No key, as configuration generated from the tenant has none: adding
	// one would be a change of its own.
	const config = `resource "pushsecurity_domain_category_blocking" "test" {
  rules = [{
    name     = "r"
    enabled  = true
    mode     = "MONITOR"
    criteria = { domain_categories = { matches = ["24"] } }
  }]
}`
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				PreConfig: func() {
					stub.seedControl(controlspec.DomainCategoryBlocking, map[string]any{
						"name": "r", "enabled": true, "mode": "MONITOR",
						"createDetections": false, "ignoredDomains": []any{},
						"criteria": map[string]any{
							"domainCategories": map[string]any{"matches": []any{"24"}},
						},
					})
				},
				Config:             config,
				ResourceName:       domainCategoryResource,
				ImportState:        true,
				ImportStateId:      "default",
				ImportStatePersist: true,
			},
			{
				Config: config,
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
				Check: resource.TestCheckNoResourceAttr(domainCategoryResource, "rules.0.ignored_domains"),
			},
		},
	})
}

// TestDomainCategoryBlocking_withoutTheAddOn: the API hides the control from a
// tenant without the add-on, answering as for a path it does not serve. The
// error says so, rather than pointing only at the base URL.
func TestDomainCategoryBlocking_withoutTheAddOn(t *testing.T) {
	stub := offlineTenant(t)
	stub.hideAddOns()
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{{
			Config:      domainCategoryRules(domainCategoryRule("r", "MONITOR")),
			ExpectError: regexp.MustCompile(`without the domain categorization\s+add-on`),
		}},
	})
}

// domainCategoryRules is a domain category blocking resource holding these
// rules, each an HCL object.
func domainCategoryRules(rules ...string) string {
	return "resource \"pushsecurity_domain_category_blocking\" \"test\" {\n  rules = [" +
		strings.Join(rules, ", ") + "]\n}\n"
}

// domainCategoryRule is a rule matching gambling sites, keyed and named key,
// with any extra attributes given.
func domainCategoryRule(key, mode string, extra ...string) string {
	lines := append([]string{
		fmt.Sprintf("key      = %q", key),
		fmt.Sprintf("name     = %q", key),
		"enabled  = true",
		fmt.Sprintf("mode     = %q", mode),
		`criteria = { domain_categories = { matches = ["24"] } }`,
	}, extra...)
	return "{\n      " + strings.Join(lines, "\n      ") + "\n    }"
}

// TestMissingAddOn: the acceptance tests skip a control behind an add-on the
// tenant does not have, and only that.
func TestMissingAddOn(t *testing.T) {
	t.Setenv(resource.EnvTfAcc, "1")
	stub := offlineTenant(t)
	if why := missingAddOn(t, controlspec.DomainCategoryBlocking); why != "" {
		t.Errorf("with the add-on, missingAddOn = %q, want none", why)
	}
	stub.hideAddOns()
	if why := missingAddOn(t, controlspec.DomainCategoryBlocking); !strings.Contains(why, "domain categorization add-on") {
		t.Errorf("without the add-on, missingAddOn = %q, want it to name the add-on", why)
	}
	if why := missingAddOn(t, controlspec.FileDownloadBlocking); why != "" {
		t.Errorf("for a control behind no add-on, missingAddOn = %q, want none", why)
	}
}
