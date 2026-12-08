package provider

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/knownvalue"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
	"github.com/hashicorp/terraform-plugin-testing/tfjsonpath"

	"github.com/pushsecurity/terraform-provider-pushsecurity/internal/pushapi"
)

// TestSettings_branding drives branding through adoption, a help link change,
// hiding and showing the link again, import, and changes made in the console.
func TestSettings_branding(t *testing.T) {
	stub := offlineTenant(t)
	stub.seedSettings([]string{"example.com"}, true)

	const colors = `
resource "pushsecurity_settings" "this" {
  branding = {
    theme        = "LIGHT"
    border_color = "#1A2B3C"
  }
}
`
	const helpText = `
resource "pushsecurity_settings" "this" {
  branding = {
    theme            = "LIGHT"
    border_color     = "#1A2B3C"
    help_link_hidden = false
    help_link_text   = "Ask IT"
  }
}
`
	const hidden = `
resource "pushsecurity_settings" "this" {
  branding = {
    theme            = "LIGHT"
    border_color     = "#1A2B3C"
    help_link_hidden = true
  }
}
`
	const shown = `
resource "pushsecurity_settings" "this" {
  branding = {
    theme            = "LIGHT"
    border_color     = "#1A2B3C"
    help_link_hidden = false
  }
}
`
	colorsUpdate := map[string]any{"branding": map[string]any{"theme": "LIGHT", "borderColor": "#1A2B3C"}}
	textUpdate := map[string]any{"branding": map[string]any{
		"helpLinkHidden": false, "helpLinkText": "Ask IT", "helpLinkUrl": defaultHelpLinkURL,
	}}
	hideUpdate := map[string]any{"branding": map[string]any{
		"helpLinkHidden": true, "helpLinkText": nil, "helpLinkUrl": nil,
	}}
	showUpdate := map[string]any{"branding": map[string]any{
		"helpLinkHidden": false, "helpLinkText": nil, "helpLinkUrl": nil,
	}}

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				// Adoption sends the configured settings alone, and reads the
				// rest of branding, and the other attributes, from the tenant.
				Config: colors,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(settingsAddr, "branding.theme", "LIGHT"),
					resource.TestCheckResourceAttr(settingsAddr, "branding.border_color", "#1A2B3C"),
					resource.TestCheckResourceAttr(settingsAddr, "branding.link_color", "#02B0E6"),
					resource.TestCheckResourceAttr(settingsAddr, "branding.help_link_text", defaultHelpLinkText),
					resource.TestCheckNoResourceAttr(settingsAddr, "branding.logo_id"),
					resource.TestCheckResourceAttr(settingsAddr, "monitored_domains.#", "1"),
					checkSettingsUpdates(stub, colorsUpdate),
				),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
			{
				// The help link goes as a whole: the URL, not configured, is
				// sent as the tenant holds it.
				Config: helpText,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(settingsAddr, "branding.help_link_text", "Ask IT"),
					resource.TestCheckResourceAttr(settingsAddr, "branding.help_link_url", defaultHelpLinkURL),
					checkSettingsUpdates(stub, colorsUpdate, textUpdate),
				),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
			{
				// Hiding the link clears its text and URL, and the plan says so.
				Config: hidden,
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectKnownValue(settingsAddr,
							tfjsonpath.New("branding").AtMapKey("help_link_text"), knownvalue.Null()),
					},
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(settingsAddr, "branding.help_link_hidden", "true"),
					resource.TestCheckNoResourceAttr(settingsAddr, "branding.help_link_text"),
					resource.TestCheckNoResourceAttr(settingsAddr, "branding.help_link_url"),
					checkSettingsUpdates(stub, colorsUpdate, textUpdate, hideUpdate),
				),
			},
			{
				// Showing it again brings back the Push defaults.
				Config: shown,
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectUnknownValue(settingsAddr,
							tfjsonpath.New("branding").AtMapKey("help_link_text")),
					},
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(settingsAddr, "branding.help_link_text", defaultHelpLinkText),
					resource.TestCheckResourceAttr(settingsAddr, "branding.help_link_url", defaultHelpLinkURL),
					checkSettingsUpdates(stub, colorsUpdate, textUpdate, hideUpdate, showUpdate),
					checkBranding(stub, map[string]any{
						"helpLinkHidden": false, "helpLinkText": defaultHelpLinkText, "theme": "LIGHT",
					}),
				),
			},
			{
				ResourceName:                         settingsAddr,
				ImportState:                          true,
				ImportStateId:                        "default",
				ImportStateVerify:                    true,
				ImportStateVerifyIdentifierAttribute: "monitor_all_domains",
			},
			{
				// A console change to a setting left out plans nothing; the
				// logo, uploaded in the console, is read.
				PreConfig: func() {
					stub.seedBranding(map[string]any{"linkColor": "#00FF00", "logoId": "f3133cea"})
				},
				Config:   shown,
				PlanOnly: true,
			},
			{
				// A console change to a configured setting is put back, and
				// nothing else is sent.
				PreConfig: func() {
					stub.seedBranding(map[string]any{"theme": "DARK"})
				},
				Config: shown,
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectResourceAction(settingsAddr, plancheck.ResourceActionUpdate),
					},
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(settingsAddr, "branding.theme", "LIGHT"),
					resource.TestCheckResourceAttr(settingsAddr, "branding.link_color", "#00FF00"),
					resource.TestCheckResourceAttr(settingsAddr, "branding.logo_id", "f3133cea"),
					checkSettingsUpdates(stub, colorsUpdate, textUpdate, hideUpdate, showUpdate,
						map[string]any{"branding": map[string]any{"theme": "LIGHT"}}),
				),
			},
		},
	})
}

// TestSettings_brandingAdoptionKeepsTheTenantsHelpLink: a create that sets
// part of the help link sends the rest as the tenant holds it, not the Push
// defaults.
func TestSettings_brandingAdoptionKeepsTheTenantsHelpLink(t *testing.T) {
	stub := offlineTenant(t)
	stub.seedBranding(map[string]any{"helpLinkText": "Ask the service desk"})

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{{
			Config: `
resource "pushsecurity_settings" "this" {
  branding = {
    help_link_hidden = false
    help_link_url    = "https://intranet.example.com/push"
  }
}
`,
			Check: resource.ComposeAggregateTestCheckFunc(
				resource.TestCheckResourceAttr(settingsAddr, "branding.help_link_text", "Ask the service desk"),
				checkSettingsUpdates(stub, map[string]any{"branding": map[string]any{
					"helpLinkHidden": false,
					"helpLinkText":   "Ask the service desk",
					"helpLinkUrl":    "https://intranet.example.com/push",
				}}),
			),
			ConfigPlanChecks: resource.ConfigPlanChecks{
				PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
			},
		}},
	})
}

// TestSettings_configurationWithoutBrandingLeavesIt: an existing
// configuration, written before branding, plans no change to it and sends
// none.
func TestSettings_configurationWithoutBrandingLeavesIt(t *testing.T) {
	stub := offlineTenant(t)
	stub.seedBranding(map[string]any{"theme": "LIGHT"})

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
					resource.TestCheckResourceAttr(settingsAddr, "branding.theme", "LIGHT"),
					checkSettingsUpdates(stub, map[string]any{"monitorAllDomains": false}),
				),
			},
			{
				PreConfig: func() { stub.seedBranding(map[string]any{"theme": "DARK"}) },
				Config:    config,
				PlanOnly:  true,
			},
		},
	})
	if got := stub.branding()["theme"]; got != "DARK" {
		t.Errorf("theme = %v after the console changed it, want DARK", got)
	}
}

// TestSettings_brandingRejectedDuringPlan: everything here fails while the
// configuration is validated, before any request is made.
func TestSettings_brandingRejectedDuringPlan(t *testing.T) {
	offlineTenant(t)

	cases := []struct {
		name, branding string
		want           *regexp.Regexp
	}{
		{
			name:     "nothing set",
			branding: `{}`,
			want:     regexp.MustCompile(`Branding sets nothing`),
		},
		{
			name:     "color",
			branding: `{ border_color = "red" }`,
			want:     regexp.MustCompile(`six hex digits`),
		},
		{
			name:     "theme",
			branding: `{ theme = "dark" }`,
			want:     regexp.MustCompile(`value must be one of`),
		},
		{
			name:     "text without hidden",
			branding: `{ help_link_text = "Ask IT" }`,
			want:     regexp.MustCompile(`help_link_hidden`),
		},
		{
			name:     "text on a hidden link",
			branding: `{ help_link_hidden = true, help_link_text = "Ask IT" }`,
			want:     regexp.MustCompile(`The help link is hidden`),
		},
		{
			name:     "text with spaces around it",
			branding: `{ help_link_hidden = false, help_link_text = " Ask IT " }`,
			want:     regexp.MustCompile(`Write it as "Ask IT"`),
		},
		{
			name:     "text too long",
			branding: fmt.Sprintf(`{ help_link_hidden = false, help_link_text = "%076d" }`, 0),
			want:     regexp.MustCompile(`at most 75`),
		},
		{
			name:     "url without a path",
			branding: `{ help_link_hidden = false, help_link_url = "https://Intranet.example.com" }`,
			want:     regexp.MustCompile(`Write it as "https://intranet.example.com/"`),
		},
		{
			name:     "url over http",
			branding: `{ help_link_hidden = false, help_link_url = "http://intranet.example.com/" }`,
			want:     regexp.MustCompile(`absolute https URL`),
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resource.UnitTest(t, resource.TestCase{
				ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
				Steps: []resource.TestStep{{
					Config:      `resource "pushsecurity_settings" "this" { branding = ` + tc.branding + ` }`,
					PlanOnly:    true,
					ExpectError: tc.want,
				}},
			})
		})
	}
}

// TestSettings_brandingRefusalPointsAtTheSetting: an error the API reports
// against a branding setting is attached to that setting.
func TestSettings_brandingRefusalPointsAtTheSetting(t *testing.T) {
	stub := offlineTenant(t)
	stub.refuseNextSettingsUpdate(map[string]any{
		"branding": map[string]any{"helpLinkUrl": []string{"URL must not contain embedded credentials"}},
	})

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{{
			Config: `
resource "pushsecurity_settings" "this" {
  branding = {
    help_link_hidden = false
    help_link_url    = "https://intranet.example.com/"
  }
}
`,
			ExpectError: regexp.MustCompile(`(?s)Push API rejected the settings` +
				`.*help_link_url\s+=\s+"https://intranet.example.com/"` +
				`.*branding\.helpLinkUrl:\s+URL\s+must\s+not\s+contain\s+embedded\s+credentials`),
		}},
	})
	if got := stub.branding()["helpLinkUrl"]; got != defaultHelpLinkURL {
		t.Errorf("helpLinkUrl = %v after a refused update, want the default", got)
	}
}

// TestAccSettings_brandingRoundTrip sets every branding setting the provider
// manages to a value the tenant does not hold, hides the help link, imports,
// and puts the tenant's branding back afterwards. An empty plan after each
// apply shows that the API stores what the provider sends as it was written.
func TestAccSettings_brandingRoundTrip(t *testing.T) {
	if os.Getenv(resource.EnvTfAcc) == "" {
		t.Skipf("acceptance test; set %s to run it", resource.EnvTfAcc)
	}
	testAccPreCheck(t)
	tc := brandingRoundTripCase(t)
	tc.PreCheck = func() { testAccPreCheck(t) }
	resource.Test(t, tc)
}

// TestSettings_brandingRoundTripOffline runs the acceptance test's steps
// against the stub tenant.
func TestSettings_brandingRoundTripOffline(t *testing.T) {
	stub := offlineTenant(t)
	stub.seedSettings([]string{"example.com"}, true)
	resource.UnitTest(t, brandingRoundTripCase(t))
}

// brandingRoundTripCase reads the branding of the tenant PUSH_API_KEY points
// at, and returns steps that change all of it. It puts that branding back when
// the test ends, whether or not the steps pass.
func brandingRoundTripCase(t *testing.T) resource.TestCase {
	t.Helper()
	client, err := pushapi.New(os.Getenv(envBaseURL), os.Getenv(envAPIKey))
	if err != nil {
		t.Fatalf("building a client: %v", err)
	}
	settings, err := client.GetSettings(t.Context())
	if err != nil {
		t.Fatalf("reading the tenant's settings: %v", err)
	}
	if settings.Branding == nil {
		t.Fatal("the API serves no branding settings")
	}
	before := *settings.Branding
	t.Cleanup(func() { restoreBranding(t, client, before) })

	// Each value differs from the tenant's, so every one is sent. The colors
	// are lower case, and the URL has a mixed-case path, a query and a
	// fragment, to show the API stores them as written.
	other := func(have, a, b string) string {
		if strings.EqualFold(have, a) {
			return b
		}
		return a
	}
	deref := func(s *string) string {
		if s == nil {
			return ""
		}
		return *s
	}
	want := pushapi.Branding{
		LogoID:         before.LogoID,
		BorderColor:    other(before.BorderColor, "#1a2b3c", "#2b3c4d"),
		ButtonColor:    other(before.ButtonColor, "#4d5e6f", "#5e6f7a"),
		LinkColor:      other(before.LinkColor, "#7a8b9c", "#8b9cad"),
		Alignment:      other(before.Alignment, "LEFT", "CENTRE"),
		Theme:          other(before.Theme, "LIGHT", "DARK"),
		HelpLinkHidden: false,
	}
	text := other(deref(before.HelpLinkText), "Terraform acceptance test", "Terraform acceptance test, again")
	link := other(deref(before.HelpLinkURL),
		"https://example.com/TFAcc/help?topic=push#why", "https://example.com/TFAcc/again?topic=push#why")
	want.HelpLinkText, want.HelpLinkURL = &text, &link

	config := func(helpLink string) string {
		return fmt.Sprintf(`
resource "pushsecurity_settings" "this" {
  branding = {
    border_color = %q
    button_color = %q
    link_color   = %q
    alignment    = %q
    theme        = %q
%s
  }
}
`, want.BorderColor, want.ButtonColor, want.LinkColor, want.Alignment, want.Theme, helpLink)
	}
	shown := config(fmt.Sprintf("    help_link_hidden = false\n    help_link_text   = %q\n    help_link_url    = %q",
		text, link))
	hidden := config("    help_link_hidden = true")
	wantHidden := want
	wantHidden.HelpLinkHidden, wantHidden.HelpLinkText, wantHidden.HelpLinkURL = true, nil, nil

	return resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: shown,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(settingsAddr, "branding.border_color", want.BorderColor),
					resource.TestCheckResourceAttr(settingsAddr, "branding.button_color", want.ButtonColor),
					resource.TestCheckResourceAttr(settingsAddr, "branding.link_color", want.LinkColor),
					resource.TestCheckResourceAttr(settingsAddr, "branding.alignment", want.Alignment),
					resource.TestCheckResourceAttr(settingsAddr, "branding.theme", want.Theme),
					resource.TestCheckResourceAttr(settingsAddr, "branding.help_link_hidden", "false"),
					resource.TestCheckResourceAttr(settingsAddr, "branding.help_link_text", text),
					resource.TestCheckResourceAttr(settingsAddr, "branding.help_link_url", link),
					checkStoredBranding(client, want),
				),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
			{
				Config: hidden,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(settingsAddr, "branding.help_link_hidden", "true"),
					resource.TestCheckNoResourceAttr(settingsAddr, "branding.help_link_text"),
					resource.TestCheckNoResourceAttr(settingsAddr, "branding.help_link_url"),
					checkStoredBranding(client, wantHidden),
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
	}
}

// checkStoredBranding asserts that the tenant holds exactly this branding.
func checkStoredBranding(client *pushapi.Client, want pushapi.Branding) resource.TestCheckFunc {
	return func(*terraform.State) error {
		settings, err := client.GetSettings(context.Background())
		if err != nil {
			return fmt.Errorf("reading the tenant's settings: %w", err)
		}
		if settings.Branding == nil || !reflect.DeepEqual(*settings.Branding, want) {
			return fmt.Errorf("the tenant holds branding %s, want %s",
				brandingString(settings.Branding), brandingString(&want))
		}
		return nil
	}
}

// restoreBranding puts back the branding the test found. A help link that
// showed the Push defaults goes back with them written out, which reads the
// same.
func restoreBranding(t *testing.T, client *pushapi.Client, b pushapi.Branding) {
	t.Helper()
	update := pushapi.BrandingUpdate{
		BorderColor: &b.BorderColor,
		ButtonColor: &b.ButtonColor,
		LinkColor:   &b.LinkColor,
		Alignment:   &b.Alignment,
		Theme:       &b.Theme,
		HelpLink:    &pushapi.HelpLinkUpdate{Hidden: b.HelpLinkHidden, Text: b.HelpLinkText, URL: b.HelpLinkURL},
	}
	// The test's context is cancelled before cleanups run.
	after, err := client.UpdateSettings(context.Background(), pushapi.SettingsUpdate{Branding: &update})
	if err != nil {
		t.Errorf("putting the tenant's branding back to %s: %v", brandingString(&b), err)
		return
	}
	if after.Branding == nil || !reflect.DeepEqual(*after.Branding, b) {
		t.Errorf("the tenant's branding is %s after putting it back, want %s",
			brandingString(after.Branding), brandingString(&b))
	}
}

func brandingString(b *pushapi.Branding) string {
	if b == nil {
		return "<none>"
	}
	raw, err := json.Marshal(b)
	if err != nil {
		return fmt.Sprintf("%+v", *b)
	}
	return string(raw)
}

// TestCanonicalHelpLinkURL holds the check to the rewrites the API makes:
// what it would store differently is rewritten, and what this check does not
// reproduce is refused.
func TestCanonicalHelpLinkURL(t *testing.T) {
	stored := map[string]string{
		"https://example.com/":                    "https://example.com/",
		"https://example.com":                     "https://example.com/",
		"HTTPS://Example.COM/Path":                "https://example.com/Path",
		"https://example.com:443/help":            "https://example.com/help",
		"https://example.com:8443":                "https://example.com:8443/",
		"https://example.com/help?topic=push#why": "https://example.com/help?topic=push#why",
		"https://example.com/a%20b":               "https://example.com/a%20b",
		"https://example.com?":                    "https://example.com/?",
		"https://xn--bcher-kva.example/":          "https://xn--bcher-kva.example/",
	}
	for in, want := range stored {
		got, problem := canonicalHelpLinkURL(in)
		if problem != "" || got != want {
			t.Errorf("canonicalHelpLinkURL(%q) = %q, %q; want %q", in, got, problem, want)
		}
	}
	refused := []string{
		"",
		"http://example.com/",
		"example.com",
		"https://user:pass@example.com/",
		"https://example.com/a b",
		"https://example.com/über",
		"https://bücher.example/",
		"https://example.com/a/../b",
		"https://example.com/{id}",
		"https:example.com",
		"https://example.com/?q='x'",
	}
	for _, in := range refused {
		if got, problem := canonicalHelpLinkURL(in); problem == "" {
			t.Errorf("canonicalHelpLinkURL(%q) = %q with no problem, want it refused", in, got)
		}
	}
}

// TestBrandingChange covers what goes in a branding update without a plan.
func TestBrandingChange(t *testing.T) {
	text, url := defaultHelpLinkText, defaultHelpLinkURL
	tenant := storedBranding(&pushapi.Branding{
		BorderColor: "#EE4323", ButtonColor: "#FF9D29", LinkColor: "#02B0E6",
		HelpLinkText: &text, HelpLinkURL: &url, Alignment: "CENTRE", Theme: "DARK",
	})
	cfg := func(set map[string]any) types.Object {
		attrs := map[string]attr.Value{}
		for name, typ := range brandingAttrTypes {
			switch v := set[name].(type) {
			case string:
				attrs[name] = types.StringValue(v)
			case bool:
				attrs[name] = types.BoolValue(v)
			default:
				if typ == types.BoolType {
					attrs[name] = types.BoolNull()
				} else {
					attrs[name] = types.StringNull()
				}
			}
		}
		return types.ObjectValueMust(brandingAttrTypes, attrs)
	}

	cases := []struct {
		name          string
		config        map[string]any
		prior         bool // whether state holds the tenant's branding
		wantSent      map[string]any
		wantNoRequest bool
	}{
		{
			name:     "create sends every configured setting",
			config:   map[string]any{"theme": "DARK"},
			wantSent: map[string]any{"theme": "DARK"},
		},
		{
			name:          "an unchanged setting is not sent again",
			config:        map[string]any{"theme": "DARK"},
			prior:         true,
			wantNoRequest: true,
		},
		{
			name:   "hiding the link sends nulls",
			config: map[string]any{"help_link_hidden": true},
			prior:  true,
			wantSent: map[string]any{
				"helpLinkHidden": true, "helpLinkText": nil, "helpLinkUrl": nil,
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			prior := types.ObjectNull(brandingAttrTypes)
			if tc.prior {
				prior = tenant
			}
			got := brandingChange(cfg(tc.config), prior, tenant)
			if tc.wantNoRequest {
				if got != nil {
					t.Errorf("brandingChange = %+v, want nil", *got)
				}
				return
			}
			if got == nil {
				t.Fatal("brandingChange = nil, want an update")
			}
			raw, err := json.Marshal(*got)
			if err != nil {
				t.Fatalf("marshalling the update: %v", err)
			}
			var sent map[string]any
			if err := json.Unmarshal(raw, &sent); err != nil {
				t.Fatalf("unmarshalling the update: %v", err)
			}
			if !reflect.DeepEqual(sent, tc.wantSent) {
				t.Errorf("sent %#v, want %#v", sent, tc.wantSent)
			}
		})
	}
}

// checkBranding asserts settings in the tenant's branding.
func checkBranding(stub *tenantStub, want map[string]any) resource.TestCheckFunc {
	return func(*terraform.State) error {
		got := stub.branding()
		for k, v := range want {
			if got[k] != v {
				return fmt.Errorf("the tenant's %s is %v, want %v", k, got[k], v)
			}
		}
		return nil
	}
}
