package config

// FormatCRAN is repositories of R packages in the layout of CRAN, as R's
// install.packages reads them (ADR 0151).
const FormatCRAN = "cran"

// RuleCRANIntegrity is the built-in rule name of a package refused because
// its file is not what the index says. Its ':' keeps it from being a
// configured rule's name.
const RuleCRANIntegrity = "cran:integrity"

// DefaultCRANURL is the upstream a cran proxy fetches from when it sets
// none: the mirror CRAN's own network serves.
const DefaultCRANURL = "https://cloud.r-project.org"
