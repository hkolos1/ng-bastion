import { defineRule, type RuleFinding } from '@ngbastion/plugin-api';
import { memberName, receiverOf, strip } from '../shared/common.js';
import { configEntry, configObject, fromLibrary, untrustedHtml, type Library } from '../shared/ui-libs.js';

const LEAFLET: Library = { modules: ['leaflet', '@bluehalo/ngx-leaflet'], globals: ['L'] };
const MAPBOX: Library = { modules: ['mapbox-gl', 'maplibre-gl'], globals: ['mapboxgl', 'maplibregl'] };
const GOOGLE: Library = { modules: ['google.maps', '@googlemaps/js-api-loader'], globals: ['google'] };

const LEAFLET_METHODS = new Set(['bindPopup', 'bindTooltip', 'setPopupContent', 'setTooltipContent', 'setContent', 'addAttribution']);

export const ngb107 = defineRule({
  meta: {
    id: 'NGB107',
    name: 'Untrusted HTML in map popups',
    category: 'angular-xss',
    defaultSeverity: 'high',
    cwe: ['CWE-79'],
    docs: {
      description:
        'Traces untrusted data into map overlays that render strings as HTML: Leaflet `bindPopup()`, `bindTooltip()`, `setContent()` and `divIcon({ html })`, Mapbox GL / MapLibre GL `Popup.setHTML()`, and Google Maps `InfoWindow` content.',
      rationale:
        'Map popups show place names, reviews and other user-supplied data and are almost always built with string templates. The map libraries assign the string to `innerHTML`; Angular sanitization is not involved. One marker with `<img src=x onerror=…>` as its name attacks every visitor of the map.',
      patterns: [
        'Leaflet: `layer.bindPopup(v)`, `bindTooltip(v)`, `setPopupContent(v)`, `setTooltipContent(v)`, `popup.setContent(v)`, `map.openPopup(v, latlng)`, `openTooltip(v, latlng)`, `addAttribution(v)`, `L.divIcon({ html: v })`; also callbacks `bindPopup((layer) => …)`',
        'Mapbox GL JS / MapLibre GL JS: `popup.setHTML(v)`',
        'Google Maps: `new google.maps.InfoWindow({ content: v })` and `infoWindow.setContent(v)`',
        'Libraries are identified by import, type or the creating expression; ambient globals (`declare const L: any`) lower confidence by one level',
        'Not reported: `setText()`, DOM elements as content, values passed through an `escape…` / `sanitize…` function or DOMPurify',
      ],
      limitations: [
        'GeoJSON feature properties (`onEachFeature: (f, layer) => …`) loaded by the map library are not modeled as a source.',
        'Popups kept in untyped fields that are assigned later are not recognized.',
      ],
      falsePositives: [
        'Numeric or enumerated fields of an HTTP response are reported like any other response data (medium confidence).',
      ],
      remediation:
        'Pass a DOM element whose text is set with `textContent`, use `setText()` (Mapbox / MapLibre), render an Angular component and pass its host element, or sanitize the HTML with DOMPurify.',
      example: {
        unsafe: `L.marker(pos).bindPopup(\`<b>\${place.name}</b>\`); // place from the API`,
        safe: `const label = document.createElement('b');
label.textContent = place.name;
L.marker(pos).bindPopup(label);`,
      },
      references: [
        { title: 'Leaflet — bindPopup / setContent (HTML content)', url: 'https://leafletjs.com/reference.html#popup' },
        { title: 'Mapbox GL JS — Popup.setHTML', url: 'https://docs.mapbox.com/mapbox-gl-js/api/markers/#popup#sethtml' },
        { title: 'MapLibre GL JS — Popup', url: 'https://maplibre.org/maplibre-gl-js/docs/API/classes/Popup/' },
        { title: 'Google Maps — Info windows', url: 'https://developers.google.com/maps/documentation/javascript/infowindows' },
      ],
    },
  },
  analyze(ctx) {
    const findings: RuleFinding[] = [];
    for (const call of ctx.index.calls) {
      const callee = strip(ctx, call.expression);
      const recv = receiverOf(ctx, callee);
      const name = memberName(ctx, callee) ?? ctx.symbols.callee(call)?.name;
      const arg = call.arguments[0];
      if (!name || !arg) continue;
      if (name === 'divIcon') {
        const lib = fromLibrary(ctx, callee, LEAFLET);
        const html = lib && configEntry(ctx, configObject(ctx, arg), 'html');
        if (html) findings.push(...untrustedHtml(ctx, html.node, html.value, "Leaflet divIcon 'html'", lib));
        continue;
      }
      if (!recv) continue;
      if (LEAFLET_METHODS.has(name) || ((name === 'openPopup' || name === 'openTooltip') && call.arguments.length > 1)) {
        const lib = fromLibrary(ctx, recv, LEAFLET);
        if (lib) {
          findings.push(...untrustedHtml(ctx, call, arg, `Leaflet ${name}()`, lib));
          continue;
        }
      }
      if (name === 'setHTML') {
        const lib = fromLibrary(ctx, recv, MAPBOX);
        if (lib) findings.push(...untrustedHtml(ctx, call, arg, 'Mapbox / MapLibre Popup.setHTML()', lib));
      } else if (name === 'setContent') {
        const lib = fromLibrary(ctx, recv, GOOGLE);
        if (lib) findings.push(...untrustedHtml(ctx, call, arg, 'Google Maps InfoWindow.setContent()', lib));
      }
    }
    for (const n of ctx.index.newExpressions) {
      const callee = strip(ctx, n.expression);
      if ((memberName(ctx, callee) ?? callee.getText()) !== 'InfoWindow') continue;
      const content = configEntry(ctx, configObject(ctx, n.arguments?.[0]), 'content');
      const lib = content && fromLibrary(ctx, callee, GOOGLE);
      if (lib) findings.push(...untrustedHtml(ctx, content.node, content.value, "Google Maps InfoWindow 'content'", lib));
    }
    return findings;
  },
});
