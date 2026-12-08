# Changelog

Every release is a beta until the provider is generally available, and a beta
may change resources, attributes and behaviour without a deprecation period.
Each entry says what such a change means for an existing configuration.

## 0.1.0-beta.4 (Unreleased)

### Fixes

- The provider paces its requests to stay inside the API's rate limit, which
  allows each API key ten requests a second. A run sends up to five requests
  at once, then five a second, shared by every resource in it. Until now a
  configuration covering the whole tenant could go over the limit in bursts;
  the requests the API turned away were retried, so the apply still went
  through, but a larger configuration could run out of retries. A run that
  sends more than five requests now takes at least a fifth of a second for
  each one after the fifth, so refreshing 200 resources takes about 40
  seconds. Nothing else changes for existing configurations.

## 0.1.0-beta.3 (2026-12-08)

### Resources

- `pushsecurity_domain_category_blocking`, the domain category blocking
  control: whether browsing to domains in chosen categories is monitored,
  warned on or blocked, with a list resource for `terraform query`. It needs
  the domain categorization add-on; without it the API hides the control, and
  the error says so. Existing configurations are unaffected.

### Attributes

- `pushsecurity_settings` has `branding`: the colors, alignment, theme and help
  link of Push banners and block pages. As with the resource's other
  attributes, each setting is managed only while it is set, so an existing
  configuration leaves the tenant's branding alone. The logo is uploaded in the
  console and is not managed here.

### Fixes

- `pushsecurity_account_condition_enforcement` accepts `GOOGLE_WORKSPACE` in
  `criteria.app_types`. Until now a configuration holding it, including one
  generated from a tenant whose rules use it, failed plan. Nothing else
  changes.

- A write the API times out on (HTTP 504, or a dropped connection) no longer
  fails the apply when it can be safely retried. Adding a blocked URL, creating
  an employee and merging employees are retried, since repeating them does no
  more than doing them once. A custom detection create that times out and does
  not appear is sent again, up to three times, and adopted if an earlier
  attempt turns out to have landed. Nothing changes for existing
  configurations.

- Built with Go 1.26.11, which fixes a crash in the Go HTTP/1 server
  ([GO-2026-6859](https://pkg.go.dev/vuln/GO-2026-6859)). Nothing changes for
  existing configurations.

### Documentation

- `base_url` and `PUSH_BASE_URL` document the API for tenants in the US region,
  `https://us1.api.pushsecurity.com`. The default still serves tenants in the
  EU region, so nothing changes for existing configurations.

## 0.1.0-beta.2 (2026-11-02)

### Resources

- `pushsecurity_blocked_url`, one pattern in the blocked URL list, for a list
  Terraform shares with patterns added outside it, such as by an
  incident-response workflow over the API. Destroying it leaves the URL
  blocked, as the API cannot remove a single entry. Existing configurations
  are unaffected: `pushsecurity_blocked_urls` still owns the whole list.

## 0.1.0-beta.1 (2026-10-27)

First public release.

### Resources

- Control configurations: `pushsecurity_account_condition_enforcement`,
  `pushsecurity_app_banner`, `pushsecurity_app_banner_url_pattern`,
  `pushsecurity_browser_extension_blocking`, `pushsecurity_clipboard_blocking`,
  `pushsecurity_cloned_login_page_detection`, `pushsecurity_file_download_blocking`,
  `pushsecurity_file_upload_blocking`, `pushsecurity_malicious_browser_extension_detection`,
  `pushsecurity_malicious_copy_paste_detection`, `pushsecurity_mfa_enforcement`,
  `pushsecurity_password_logging_prevention`, `pushsecurity_phishing_tool_detection` and
  `pushsecurity_strong_password_enforcement`.
- Telemetry configurations: `pushsecurity_file_download_telemetry` and
  `pushsecurity_file_upload_telemetry`.
- `pushsecurity_custom_detection`, `pushsecurity_blocked_urls` and `pushsecurity_settings`.
- `pushsecurity_employee`, `pushsecurity_employee_merge` and `pushsecurity_employee_merge_rule`.

Every resource except `pushsecurity_employee_merge` and
`pushsecurity_employee_merge_rule` has a resource identity, so Terraform 1.12
and later can import it with `identity` in an import block in place of `id`.

### List resources

- Every control and telemetry configuration, `pushsecurity_custom_detection`,
  `pushsecurity_blocked_urls`, `pushsecurity_settings` and
  `pushsecurity_employee` has a list resource, so Terraform 1.14 and later can
  find a tenant's existing configuration with `terraform query` and write the
  resources and import blocks that adopt it. Results warn about configuration
  the first plan will reject.

### Data sources

- `pushsecurity_app`, `pushsecurity_apps`, `pushsecurity_app_categories`, `pushsecurity_custom_detections`,
  `pushsecurity_employee` and `pushsecurity_employees`.

