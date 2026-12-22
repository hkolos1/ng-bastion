import { HttpClient } from '@angular/common/http';
import { inject, Injectable } from '@angular/core';
import { ActivatedRoute } from '@angular/router';

@Injectable()
export class OrderLookup {
  private readonly http = inject(HttpClient);
  private readonly route = inject(ActivatedRoute);

  load() {
    const id = this.route.snapshot.queryParamMap.get('order') ?? '';
    // NGB124: a prepared link can add fields or a mutation to the document.
    return this.http.post('/graphql', { query: `query { order(id: "${id}") { total } }` });
  }

  /** Safe counterpart: the document is constant and the value is a variable. */
  loadSafely() {
    const id = this.route.snapshot.queryParamMap.get('order') ?? '';
    return this.http.post('/graphql', { query: 'query Order($id: ID!) { order(id: $id) { total } }', variables: { id } });
  }
}
