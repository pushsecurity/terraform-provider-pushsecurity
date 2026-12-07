# Needs the domain categorization add-on. Without it, the API hides the
# control and every plan of this resource fails.
resource "pushsecurity_domain_category_blocking" "this" {
  globals = {
    # Never acted on, whatever their category.
    ignored_domains = ["*.example.com", "partner.example.org"]
  }

  rules = [
    {
      key     = "block-gambling"
      name    = "Block gambling sites"
      enabled = true
      mode    = "BLOCK"
      title   = "Site blocked"
      subtext = "Gambling sites are blocked by your organization's browsing policy."

      # severity is required when create_detections is true, and rejected
      # otherwise. Left out, create_detections is false.
      create_detections = true
      severity          = "MEDIUM"

      criteria = {
        # AlphaMountain category identifiers: 24 is gambling.
        domain_categories = { matches = ["24"] }
      }
    },
    {
      key               = "warn-newly-registered"
      name              = "Warn on newly registered domains"
      enabled           = true
      mode              = "WARN"
      title             = "This site is new"
      subtext           = "Newly registered domains are often used for phishing."
      button_text       = "Continue anyway" # required for WARN, rejected for any other mode
      display_frequency = "ONCE_PER_TAB"    # likewise
      ignored_domains   = ["new-vendor.example.net"]

      criteria = {
        domain_categories = { matches = ["87"] } # newly registered
        employee_groups   = { matches = ["Contractors"], action = "EXCLUDE" }
      }
    },
    {
      key     = "monitor-file-sharing"
      name    = "Monitor file sharing"
      enabled = true
      mode    = "MONITOR"
      # The events this rule generates record the domain alone.
      url_granularity = "DOMAIN"

      criteria = {
        domain_categories = { matches = ["20"] } # file sharing and storage
        profile_scope     = "COMPANY_DOMAIN"
      }
    },
  ]
}
