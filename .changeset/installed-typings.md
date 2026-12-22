---
'@ngbastion/core': minor
'@ngbastion/rules': minor
---

Server rules now work in projects that have `@types/node` and `@types/express` installed. Type origins named the typings package (`@types/node`) instead of the module (`fs`, `express`), so NGB061, NGB069, NGB076, NGB077, NGB078 and other server rules silently found nothing there. Expect new findings in server code on upgrade.
