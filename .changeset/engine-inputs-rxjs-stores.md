---
'@ngbastion/core': minor
---

Follow data through component inputs, more RxJS operators and state stores.

- `@Input()`, `input()` and `model()` are traced to the parent template bindings and `setInput()` calls. A component without a visible parent stays unresolved.
- `scan`, `reduce`, `mergeScan`, `switchScan`, `withLatestFrom`, `combineLatestWith`, `mergeWith`, `concatWith`, `pairwise`, `toArray` and `bufferTime` are modeled. Tuple elements and object fields are followed separately.
- NgRx selectors, reducers and action payloads, and `@ngrx/signals` stores are traced per state field.
- The content of a file read through Node's `fs` no longer inherits the taint of its path.
