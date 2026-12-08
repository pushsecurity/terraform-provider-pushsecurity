package provider

import (
	"context"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/boolplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/objectplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/pushsecurity/terraform-provider-pushsecurity/internal/pushapi"
)

// The branding attribute of pushsecurity_settings: how Push banners and block
// pages look. It follows the resource's rule that an attribute is managed only
// while it is set, down to each setting inside it.

// brandingAttrTypes is the shape of the branding object.
var brandingAttrTypes = map[string]attr.Type{
	"logo_id":          types.StringType,
	"border_color":     types.StringType,
	"button_color":     types.StringType,
	"link_color":       types.StringType,
	"alignment":        types.StringType,
	"theme":            types.StringType,
	"help_link_hidden": types.BoolType,
	"help_link_text":   types.StringType,
	"help_link_url":    types.StringType,
}

// brandingAPINames maps each settable branding attribute to its wire name, for
// placing the API's field errors.
var brandingAPINames = map[string]string{
	"borderColor":    "border_color",
	"buttonColor":    "button_color",
	"linkColor":      "link_color",
	"alignment":      "alignment",
	"theme":          "theme",
	"helpLinkHidden": "help_link_hidden",
	"helpLinkText":   "help_link_text",
	"helpLinkUrl":    "help_link_url",
}

// The API's limits on the help link.
const (
	maxHelpLinkTextLength = 75
	maxHelpLinkURLLength  = 2048
)

var hexColor = regexp.MustCompile(`^#[0-9a-fA-F]{6}$`)

func brandingSchema() schema.SingleNestedAttribute {
	color := func(what string) schema.StringAttribute {
		return schema.StringAttribute{
			Optional: true,
			Computed: true,
			MarkdownDescription: "Hex color of the banner " + what + ", such as `#1A2B3C`. " +
				"Left out, it is read from the tenant, which shows the Push default until " +
				"someone changes it.",
			PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			Validators: []validator.String{
				stringvalidator.RegexMatches(hexColor, "must be a # followed by six hex digits"),
			},
		}
	}
	return schema.SingleNestedAttribute{
		Optional: true,
		Computed: true,
		MarkdownDescription: "How Push banners and block pages look. Each setting is managed " +
			"only while it is set, like the resource's other attributes: one left out is read " +
			"from the tenant and left to the console. The logo is uploaded in the console and " +
			"is not managed here.",
		PlanModifiers: []planmodifier.Object{objectplanmodifier.UseStateForUnknown()},
		Attributes: map[string]schema.Attribute{
			"logo_id": schema.StringAttribute{
				Computed: true,
				MarkdownDescription: "The identifier of the custom logo, or null while banners " +
					"show the Push logo.",
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"border_color": color("border"),
			"button_color": color("buttons"),
			"link_color":   color("links"),
			"alignment": schema.StringAttribute{
				Optional:            true,
				Computed:            true,
				MarkdownDescription: "Banner text alignment: `LEFT` or `CENTRE`.",
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
				Validators:          []validator.String{stringvalidator.OneOf("LEFT", "CENTRE")},
			},
			"theme": schema.StringAttribute{
				Optional:            true,
				Computed:            true,
				MarkdownDescription: "Banner theme: `LIGHT` or `DARK`.",
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
				Validators:          []validator.String{stringvalidator.OneOf("LIGHT", "DARK")},
			},
			"help_link_hidden": schema.BoolAttribute{
				Optional: true,
				Computed: true,
				MarkdownDescription: "Whether the help link on banners is hidden. While it is, " +
					"`help_link_text` and `help_link_url` are null and must not be set.\n\n" +
					"The API changes the help link as a whole, so setting any part of it sends " +
					"all three: a part left out keeps the value the tenant has, except that " +
					"showing a hidden link shows the Push default text and URL.",
				PlanModifiers: []planmodifier.Bool{boolplanmodifier.UseStateForUnknown()},
			},
			"help_link_text": schema.StringAttribute{
				Optional: true,
				Computed: true,
				MarkdownDescription: "Title of the help link, at most 75 characters. Requires " +
					"`help_link_hidden = false`. The API trims surrounding spaces and refuses " +
					"control characters, so both are rejected during plan.",
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
				Validators: []validator.String{
					helpLinkTextValidator{},
					stringvalidator.AlsoRequires(path.MatchRelative().AtParent().AtName("help_link_hidden")),
				},
			},
			"help_link_url": schema.StringAttribute{
				Optional: true,
				Computed: true,
				MarkdownDescription: "Destination of the help link: an absolute `https` URL " +
					"without a username, password or spaces. Requires `help_link_hidden = " +
					"false`.\n\n" +
					"The API stores a URL in a standard form, such as with a trailing slash after " +
					"a bare host and the host in lower case. A URL not already in that form would " +
					"differ from the stored one after every apply, so it is rejected during plan " +
					"with the form to write instead.",
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
				Validators: []validator.String{
					helpLinkURLValidator{},
					stringvalidator.AlsoRequires(path.MatchRelative().AtParent().AtName("help_link_hidden")),
				},
			},
		},
	}
}

// validateBranding checks what the schema cannot: a branding block that sets
// nothing, and a hidden help link that is given text or a URL.
func validateBranding(branding types.Object) diag.Diagnostics {
	var diags diag.Diagnostics
	if branding.IsNull() || branding.IsUnknown() {
		return diags
	}
	attrs := branding.Attributes()
	set := 0
	for name := range brandingAPINames {
		if v, ok := attrs[brandingAPINames[name]]; ok && !v.IsNull() {
			set++
		}
	}
	if set == 0 {
		diags.AddAttributeError(path.Root("branding"), "Branding sets nothing",
			"Set at least one branding setting, or leave branding out to leave it to the console.")
	}

	hidden, _ := attrs["help_link_hidden"].(types.Bool)
	if hidden.IsNull() || hidden.IsUnknown() || !hidden.ValueBool() {
		return diags
	}
	for _, name := range []string{"help_link_text", "help_link_url"} {
		if v := attrs[name]; v != nil && !v.IsNull() {
			diags.AddAttributeError(path.Root("branding").AtName(name), "The help link is hidden",
				name+" must not be set while help_link_hidden is true: a hidden link has no text "+
					"or URL. Remove it, or set help_link_hidden = false.")
		}
	}
	return diags
}

// planHelpLink settles the help link's text and URL in the plan. Each
// unconfigured part was planned as its value in state, which is wrong in two
// cases: hiding the link clears both, and showing a hidden one brings the
// Push defaults back, which only the apply can read.
func planHelpLink(config, planned types.Object) (types.Object, diag.Diagnostics) {
	if config.IsNull() || planned.IsNull() || planned.IsUnknown() {
		return planned, nil
	}
	attrs := planned.Attributes()
	hidden, _ := attrs["help_link_hidden"].(types.Bool)
	if hidden.IsUnknown() || hidden.IsNull() {
		return planned, nil
	}
	cfg := config.Attributes()
	changed := false
	next := make(map[string]attr.Value, len(attrs))
	for k, v := range attrs {
		next[k] = v
	}
	for _, name := range []string{"help_link_text", "help_link_url"} {
		v := attrs[name]
		switch {
		case hidden.ValueBool() && !v.IsNull():
			next[name] = types.StringNull()
			changed = true
		case !hidden.ValueBool() && v.IsNull() && cfg[name].IsNull():
			next[name] = types.StringUnknown()
			changed = true
		}
	}
	if !changed {
		return planned, nil
	}
	return types.ObjectValue(brandingAttrTypes, next)
}

// brandingChange works out the branding update that brings the tenant to the
// configured branding. prior is the branding in state, null on create, which
// sends every configured setting. current is the branding the tenant holds,
// which fills in any part of the help link that is not configured. It returns
// nil when nothing configured differs from prior.
func brandingChange(config, prior, current types.Object) *pushapi.BrandingUpdate {
	if config.IsNull() || config.IsUnknown() {
		return nil
	}
	cfg := config.Attributes()
	attrsOf := func(o types.Object) map[string]attr.Value {
		if o.IsNull() || o.IsUnknown() {
			return nil
		}
		return o.Attributes()
	}
	before, was := attrsOf(prior), attrsOf(current)
	differs := func(name string) bool {
		v := cfg[name]
		if v.IsNull() {
			return false
		}
		return before == nil || !v.Equal(before[name])
	}
	str := func(name string) *string {
		s := cfg[name].(types.String).ValueString()
		return &s
	}

	var u pushapi.BrandingUpdate
	for name, field := range map[string]**string{
		"border_color": &u.BorderColor,
		"button_color": &u.ButtonColor,
		"link_color":   &u.LinkColor,
		"alignment":    &u.Alignment,
		"theme":        &u.Theme,
	} {
		if differs(name) {
			*field = str(name)
		}
	}

	if differs("help_link_hidden") || differs("help_link_text") || differs("help_link_url") {
		h := &pushapi.HelpLinkUpdate{Hidden: cfg["help_link_hidden"].(types.Bool).ValueBool()}
		if !h.Hidden {
			wasHidden := false
			if was != nil {
				if b, ok := was["help_link_hidden"].(types.Bool); ok {
					wasHidden = b.ValueBool()
				}
			}
			part := func(name string) *string {
				if v := cfg[name].(types.String); !v.IsNull() {
					s := v.ValueString()
					return &s
				}
				// A part left out keeps the tenant's value; a hidden link
				// has none, so it shows the Push default.
				if was == nil || wasHidden {
					return nil
				}
				if v, ok := was[name].(types.String); ok && !v.IsNull() && !v.IsUnknown() {
					s := v.ValueString()
					return &s
				}
				return nil
			}
			h.Text = part("help_link_text")
			h.URL = part("help_link_url")
		}
		u.HelpLink = h
	}

	if u == (pushapi.BrandingUpdate{}) {
		return nil
	}
	return &u
}

// storedBranding is the branding as the tenant holds it.
func storedBranding(b *pushapi.Branding) types.Object {
	if b == nil {
		return types.ObjectNull(brandingAttrTypes)
	}
	return types.ObjectValueMust(brandingAttrTypes, map[string]attr.Value{
		"logo_id":          types.StringPointerValue(b.LogoID),
		"border_color":     types.StringValue(b.BorderColor),
		"button_color":     types.StringValue(b.ButtonColor),
		"link_color":       types.StringValue(b.LinkColor),
		"alignment":        types.StringValue(b.Alignment),
		"theme":            types.StringValue(b.Theme),
		"help_link_hidden": types.BoolValue(b.HelpLinkHidden),
		"help_link_text":   types.StringPointerValue(b.HelpLinkText),
		"help_link_url":    types.StringPointerValue(b.HelpLinkURL),
	})
}

// appliedBranding is the branding to record after a write: what the tenant
// stored for each configured setting, and the planned value for each one left
// out, so that a console change landing between plan and apply surfaces on
// the next refresh rather than failing this apply.
func appliedBranding(config, planned types.Object, stored *pushapi.Branding) types.Object {
	result := storedBranding(stored)
	if result.IsNull() || planned.IsNull() || planned.IsUnknown() {
		return result
	}
	if config.IsNull() {
		return planned
	}
	cfg := config.Attributes()
	plan := planned.Attributes()
	out := result.Attributes()
	next := make(map[string]attr.Value, len(out))
	for k, v := range out {
		next[k] = v
		if c, ok := cfg[k]; ok && c.IsNull() && !plan[k].IsUnknown() {
			next[k] = plan[k]
		}
	}
	return types.ObjectValueMust(brandingAttrTypes, next)
}

// brandingErrorPath places a field error the API reported against branding.
func brandingErrorPath(f pushapi.FieldError) (path.Path, bool) {
	if len(f.Path) == 0 || f.Path[0] != "branding" {
		return path.Empty(), false
	}
	key := f.Field
	if len(f.Path) > 1 {
		key = f.Path[1]
	}
	if attrName, ok := brandingAPINames[key]; ok {
		return path.Root("branding").AtName(attrName), true
	}
	return path.Root("branding"), true
}

// helpLinkTextValidator holds help_link_text to what the API stores as sent.
type helpLinkTextValidator struct{}

func (helpLinkTextValidator) Description(context.Context) string {
	return fmt.Sprintf("must be 1 to %d characters, without surrounding spaces or control characters",
		maxHelpLinkTextLength)
}

func (v helpLinkTextValidator) MarkdownDescription(ctx context.Context) string {
	return v.Description(ctx)
}

func (helpLinkTextValidator) ValidateString(_ context.Context, req validator.StringRequest, resp *validator.StringResponse) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	s := req.ConfigValue.ValueString()
	switch {
	case strings.TrimSpace(s) == "":
		resp.Diagnostics.AddAttributeError(req.Path, "Invalid help link text",
			"The help link text must not be blank. To show the Push default text, leave "+
				"help_link_text out while showing a hidden link, or set it to that text.")
	case strings.TrimSpace(s) != s:
		resp.Diagnostics.AddAttributeError(req.Path, "Invalid help link text",
			fmt.Sprintf("The API trims surrounding spaces, so %q would be stored as %q and "+
				"differ from your configuration on every plan. Write it as %q.",
				s, strings.TrimSpace(s), strings.TrimSpace(s)))
	case utf8.RuneCountInString(s) > maxHelpLinkTextLength:
		resp.Diagnostics.AddAttributeError(req.Path, "Invalid help link text",
			fmt.Sprintf("The help link text is %d characters long; the API accepts at most %d.",
				utf8.RuneCountInString(s), maxHelpLinkTextLength))
	case strings.IndexFunc(s, isControlOrFormat) >= 0:
		resp.Diagnostics.AddAttributeError(req.Path, "Invalid help link text",
			"The help link text must not contain control or format characters, such as a "+
				"newline, a tab or a zero-width space.")
	}
}

// isControlOrFormat matches Unicode categories Cc and Cf, which the API
// refuses in help link text.
func isControlOrFormat(r rune) bool {
	return unicode.Is(unicode.Cc, r) || unicode.Is(unicode.Cf, r)
}

// helpLinkURLValidator accepts a help link URL only in the form the API
// stores it.
type helpLinkURLValidator struct{}

func (helpLinkURLValidator) Description(context.Context) string {
	return "must be an absolute https URL, in the form the API stores it"
}

func (v helpLinkURLValidator) MarkdownDescription(ctx context.Context) string {
	return v.Description(ctx)
}

func (helpLinkURLValidator) ValidateString(_ context.Context, req validator.StringRequest, resp *validator.StringResponse) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	s := req.ConfigValue.ValueString()
	canonical, problem := canonicalHelpLinkURL(s)
	switch {
	case problem != "":
		resp.Diagnostics.AddAttributeError(req.Path, "Invalid help link URL", problem)
	case canonical != s:
		resp.Diagnostics.AddAttributeError(req.Path, "Help link URL not in stored form",
			fmt.Sprintf("The API stores %q as %q, so it would differ from your configuration "+
				"on every plan. Write it as %q.", s, canonical, canonical))
	}
}

// canonicalHelpLinkURL returns s as the API stores a help link URL, or a
// reason the API, or this check, refuses it.
//
// The API parses the URL as a WHATWG URL and stores its serialisation. This
// reproduces the rewrites a hand-written URL is likely to need: a lower-case
// scheme and host, no default port, and a / after a bare host. Anything that
// would need percent-encoding, a non-ASCII host or dot segments is refused
// instead, because the exact rewrite is not worth reproducing: write it
// already encoded.
func canonicalHelpLinkURL(s string) (string, string) {
	if s == "" {
		return "", "The help link URL must not be empty."
	}
	if len(s) > maxHelpLinkURLLength {
		return "", fmt.Sprintf("The help link URL is %d characters long; the API accepts at most %d.",
			len(s), maxHelpLinkURLLength)
	}
	for _, r := range s {
		switch {
		case unicode.IsSpace(r) || isControlOrFormat(r):
			return "", "The help link URL must not contain spaces or control characters."
		case r > unicode.MaxASCII:
			return "", "The help link URL must be ASCII: percent-encode the path, and write an " +
				"international domain name in its xn-- form."
		case strings.ContainsRune("\"<>`{}\\^", r):
			return "", fmt.Sprintf("The help link URL contains %q, which the API would percent-"+
				"encode. Write it percent-encoded.", r)
		}
	}
	u, err := url.Parse(s)
	if err != nil {
		return "", fmt.Sprintf("The help link URL is not a valid URL: %v.", err)
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return "", "The help link URL must be an absolute https URL."
	}
	if u.User != nil {
		return "", "The help link URL must not contain a username or password."
	}
	if u.Host == "" || u.Hostname() == "" {
		return "", "The help link URL must name a host."
	}
	if u.Opaque != "" {
		return "", "The help link URL must be an absolute https URL, with // after the scheme."
	}
	for _, seg := range strings.Split(u.EscapedPath(), "/") {
		if l := strings.ToLower(seg); l == "." || l == ".." || l == "%2e" || l == "%2e%2e" ||
			l == ".%2e" || l == "%2e." {
			return "", "The help link URL must not contain . or .. path segments."
		}
	}
	if strings.ContainsRune(u.RawQuery, '\'') {
		return "", "The help link URL's query contains ', which the API would percent-encode. " +
			"Write it as %27."
	}

	host := strings.ToLower(u.Hostname())
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if port := u.Port(); port != "" && port != "443" {
		host += ":" + port
	}
	p := u.EscapedPath()
	if p == "" {
		p = "/"
	}
	out := "https://" + host + p
	if u.ForceQuery || u.RawQuery != "" {
		out += "?" + u.RawQuery
	}
	if strings.Contains(s, "#") {
		out += "#" + u.EscapedFragment()
	}
	return out, ""
}
