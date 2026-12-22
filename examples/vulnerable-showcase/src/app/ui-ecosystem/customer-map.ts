import { HttpClient } from '@angular/common/http';
import { Injectable, inject } from '@angular/core';
import { ActivatedRoute } from '@angular/router';
import type { ColDef, ICellRendererParams } from 'ag-grid-community';
import $ from 'jquery';
import * as L from 'leaflet';
import Swal from 'sweetalert2';

interface Customer { name: string; lat: number; lng: number }

@Injectable({ providedIn: 'root' })
export class CustomerMap {
  private readonly http = inject(HttpClient);
  private readonly route = inject(ActivatedRoute);

  /** NGB107: the customer name is parsed as HTML in every marker popup. */
  addMarkers(map: L.Map): void {
    this.http.get<Customer[]>('/api/customers').subscribe((customers) => {
      for (const c of customers) L.marker([c.lat, c.lng]).addTo(map).bindPopup(`<b>${c.name}</b>`);
    });
  }

  noResults(): void {
    const term = this.route.snapshot.queryParamMap.get('q') ?? '';
    // NGB105: SweetAlert2 does not sanitize `html`.
    void Swal.fire({ icon: 'info', html: `No results for <b>${term}</b>` });
    // NGB106: jQuery parses the string as HTML and runs scripts in it.
    $('#last-search').html(`Last search: ${term}`);
  }

  /** NGB109: the preview document runs in the origin of the application. */
  printPreview(): void {
    const title = this.route.snapshot.queryParamMap.get('title') ?? '';
    const page = new Blob([`<h1>${title}</h1>`], { type: 'text/html' });
    window.open(URL.createObjectURL(page), '_blank');
  }
}

/** NGB108: AG Grid inserts the returned string with innerHTML. */
export const customerColumns: ColDef[] = [
  { field: 'name', cellRenderer: (p: ICellRendererParams) => `<strong>${p.value}</strong>` },
];
