---
'@ngbastion/core': patch
'@ngbastion/rules': patch
---

Fix false positives found while validating NGB051–NGB100 on ten public projects: a verification result returned through a shorthand property counts as used (NGB090), server-sent event streams are not HTML responses (NGB069), and actions owned by the repository's own owner are reported with low severity and confidence instead of as third-party code (NGB093), and `HttpParams` / `URLSearchParams` objects used only as a request body are not URL parameters (NGB017).
