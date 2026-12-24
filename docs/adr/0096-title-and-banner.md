# 0096 A title and a banner for the web UI

Date: 2026-12-23
Status: Accepted (issue #379). Builds on ADR 0007 (declarative configuration),
ADR 0015 (web UI) and ADR 0061 (configuration freeze).

## Context

Every installation's web UI looked the same. Someone with a staging and a
production server could not tell them apart, and an operator had no place to
announce a maintenance window. Other registries have branding and system
notices.

## Decision

### 1. Two settings in the file

```yaml
ui:
  title: Acme packages
  banner:
    text: "Read-only on Saturday 22:00 to 23:00 UTC."
    level: warning       # or info, the default
    url: https://wiki.example.com/maintenance
```

Global settings are the file's (ADR 0007), so a change is a restart, which
rolls through the replicas without an outage. Editing at runtime would need a
table, a form, an API and an audit event for one sentence.

### 2. Plain text, bounded

Title and text are one line without control characters, at most 40 and 300
characters, and without the invisible ones that disguise a text (bidi
overrides, zero-width spaces; the joiners of Persian and of emoji stay). They
are escaped like every other value. The title fits the header
beside the mark. 300 characters are about seven lines on a phone.

A level is a colour, an icon and, for a warning, a word for screen readers.
There are two: a third would need a rule for when to use it. The link is https
only, without user info, and its text is fixed.

### 3. On every page, so public

The sign-in pages show both, because that is where a notice about signing in
helps, and where people check which server they are at. So anyone who reaches
the server can read them, and the documentation says so. The settings page and
`GET /api/v1/settings` show them whole, where another setting that looks like a
URL would be redacted.

They are not in API errors or in what package clients print: programs match on
those, and a client's user cannot act on most notices.

### 4. A region, not an alert

The banner is a `section` named "Notice", above the header and after the skip
link. It is not `role="alert"` or `status`: those announce a change, and this
text is there on every page load. It scrolls away with the page, so that a long
notice does not take room from a phone for good.

The page is the same as before when neither is set.

## Left out

- **A logo, HTML, CSS overrides and a footer text.** Each needs a decision about
  what the content security policy lets in, for looks alone.
- **A time window, dismissal, and a banner per repository or role.**

## Consequences

- A release from before this one refuses a file with either key. The chart
  refuses them for an image tag it knows to be too old.
- With single sign-on alone, people go to the provider without seeing the
  banner first.
