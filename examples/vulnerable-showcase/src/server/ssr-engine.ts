import { AngularNodeAppEngine } from '@angular/ssr/node';
import type { Request, Response } from 'express';

// NGB126: every Host header is accepted, so clients choose the origin of server-side requests.
export const angularApp = new AngularNodeAppEngine({ allowedHosts: ['*'] });

export function searchByName(req: Request, res: Response): void {
  // NGB125: about 30 word characters followed by "!" block the event loop.
  const valid = /^(\w+\s?)*$/.test(String(req.query['name']));
  res.json({ valid });
}
