import { describe, expect, it } from 'vitest';
import { NG, one } from './helpers.js';

const cls = (imports: string, body: string) => `${NG}${imports}
interface Place { name: string; lat: number; lng: number }
export class MapView {
  private http = inject(HttpClient);
  private route = inject(ActivatedRoute);
  q() { return this.route.snapshot.queryParams['q'] as string; }
${body}
}`;

describe('NGB107 untrusted HTML in map popups', () => {
  it('traces API data and URL parameters into Leaflet popups, tooltips and icons', async () => {
    const res = await one('NGB107', cls(`import * as L from 'leaflet';`, `  map = L.map('map');
  a() { this.http.get<Place[]>('/api/places').subscribe((ps) => ps.forEach((p) => L.marker([p.lat, p.lng]).addTo(this.map).bindPopup(\`<b>\${p.name}</b>\`))); }
  b(popup: L.Popup) { popup.setContent(this.q()); }
  c() { return L.divIcon({ html: '<i>' + this.q() + '</i>' }); }
  d() { L.marker([0, 0]).bindTooltip(() => this.q()); }
  e() { this.map.openPopup(this.q(), [0, 0]); }`));
    expect(res).toHaveLength(5);
    expect(res.every((f) => f.severity === 'high' && f.evidenceKind === 'dataflow')).toBe(true);
    expect(res.find((f) => f.message.includes('/api/places'))!.confidence).not.toBe('high');
    expect(res.filter((f) => f.confidence === 'high')).toHaveLength(4);
  });

  it('reports Mapbox / MapLibre setHTML and Google InfoWindow', async () => {
    const res = await one('NGB107', cls(`import mapboxgl from 'mapbox-gl';\nimport { Popup } from 'maplibre-gl';\ndeclare const google: any;`, `  a() { new mapboxgl.Popup().setLngLat([0, 0]).setHTML('<h3>' + this.q() + '</h3>'); }
  b() { const p = new Popup(); p.setHTML(this.q()); }
  c() { const w = new google.maps.InfoWindow({ content: this.q() }); w.setContent(this.q()); }`));
    expect(res.map((f) => f.confidence).sort()).toEqual(['high', 'high', 'medium', 'medium']);
  });

  it('safe: setText, DOM nodes, escaped values and constants', async () => {
    expect(await one('NGB107', cls(`import * as L from 'leaflet';\nimport { Popup } from 'maplibre-gl';\nimport { escapeHtml } from './escape';`, `  a() { new Popup().setText(this.q()); }
  b() { const el = document.createElement('b'); el.textContent = this.q(); L.marker([0, 0]).bindPopup(el); }
  c() { L.marker([0, 0]).bindPopup('<b>' + escapeHtml(this.q()) + '</b>'); }
  d() { L.marker([0, 0]).bindPopup('<b>Office</b>'); }`))).toEqual([]);
  });

  it('false-positive regression: setContent / setHTML of other classes', async () => {
    expect(await one('NGB107', cls(`import { Editor } from '@tiptap/core';`, `  a(e: Editor) { e.commands.setContent(this.q()); }
  b(p: Panel) { p.setContent(this.q()); p.setHTML(this.q()); p.bindPopup(this.q()); }`) + `
class Panel { setContent(v: string) { return v; } setHTML(v: string) { return v; } bindPopup(v: string) { return v; } }`)).toEqual([]);
  });
});
