import type { ElementRef } from '@angular/core';
import { ChangeDetectionStrategy, Component, DestroyRef, afterNextRender, effect, inject, signal, viewChild, viewChildren } from '@angular/core';
import layout from '../../../generated/bastion.json';
import { ThemeService } from '../../core/theme.service';
import type { BastionRenderer } from './renderer';

/**
 * Hero illustration: untrusted values travel from their sources to the bastion. The still is part of the
 * pre-rendered page; the WebGL renderer is loaded when the browser is idle and fades in over it.
 * It stays off for reduced motion and data saver until the visitor presses play, and without WebGL 2.
 */
@Component({
  selector: 'ngb-bastion-scene',
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <figure class="bastion">
      <div class="bastion-stage" [class.live]="live()">
        <div class="bastion-still" aria-hidden="true"></div>
        <canvas #canvas aria-hidden="true"></canvas>
        <ul class="bastion-sources" aria-label="Sources of untrusted data">
          @for (s of sources; track s.name) {
            <li #label [style.left.%]="s.x" [style.top.%]="s.y">{{ s.name }}</li>
          }
        </ul>
        @if (controllable()) {
          <button class="bastion-toggle" type="button" (click)="toggle()">
            <svg viewBox="0 0 16 16" aria-hidden="true"><path [attr.d]="playing() ? 'M5 3.5v9M11 3.5v9' : 'M5 3.2v9.6L12.5 8Z'" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/></svg>
            <span>{{ playing() ? 'Pause' : 'Play' }} animation</span>
          </button>
        }
      </div>
      <figcaption>
        <ul class="bastion-legend">
          <li class="is-untrusted">Untrusted value</li>
          <li class="is-safe">Passed a check, no finding</li>
          <li class="is-caught">Reaches a sink unchecked, reported</li>
        </ul>
        <p>An illustration. NgBastion reads your source code before you ship; it does not filter live traffic.</p>
      </figcaption>
    </figure>
  `,
})
export class BastionScene {
  protected readonly sources = ['URL parameter', 'Window message', 'HTTP response'].map((name, i) => ({ name, ...layout.labels[i]! }));
  protected readonly live = signal(false);
  protected readonly playing = signal(false);
  protected readonly controllable = signal(false);

  private readonly theme = inject(ThemeService).theme;
  private readonly canvas = viewChild.required<ElementRef<HTMLCanvasElement>>('canvas');
  private renderer: BastionRenderer | null = null;
  private loading = false;
  private destroyed = false;
  private visible = false;
  private raf = 0;
  private last = 0;
  private width = 0;
  private readonly labels = viewChildren<ElementRef<HTMLElement>>('label');
  private readonly cleanup: (() => void)[] = [];

  constructor() {
    afterNextRender(() => this.start());
    effect(() => {
      const theme = this.theme();
      this.renderer?.setTheme(theme);
      this.paint(0);
    });
    inject(DestroyRef).onDestroy(() => {
      this.destroyed = true;
      this.stop();
    });
  }

  protected toggle(): void {
    this.playing.update((p) => !p);
    if (this.playing() && !this.renderer) void this.load();
    this.schedule();
  }

  private start(): void {
    if (typeof matchMedia !== 'function' || typeof WebGL2RenderingContext === 'undefined') return;
    const canvas = this.canvas().nativeElement;
    this.controllable.set(true);

    const seen = new IntersectionObserver(([entry]) => {
      this.visible = entry!.isIntersecting;
      this.schedule();
    });
    seen.observe(canvas);
    const sized = new ResizeObserver(([entry]) => {
      this.width = entry!.contentRect.width;
      this.renderer?.resize(this.width);
      this.paint(0);
    });
    sized.observe(canvas);
    const events = new AbortController();
    const { signal } = events;
    document.addEventListener('visibilitychange', () => this.schedule(), { signal });
    canvas.addEventListener('webglcontextlost', () => this.giveUp(), { signal });
    if (matchMedia('(hover: hover) and (pointer: fine)').matches) {
      addEventListener('pointermove', (e) => this.renderer?.point((e.clientX / innerWidth) * 2 - 1, (e.clientY / innerHeight) * 2 - 1), { signal, passive: true });
    }
    const reduced = matchMedia('(prefers-reduced-motion: reduce)');
    reduced.addEventListener('change', (e) => { if (e.matches) this.playing.set(false); }, { signal });
    this.cleanup.push(() => seen.disconnect(), () => sized.disconnect(), () => events.abort());

    const saveData = (navigator as Navigator & { connection?: { saveData?: boolean } }).connection?.saveData;
    if (reduced.matches || saveData) return;
    this.playing.set(true);
    const idle = 'requestIdleCallback' in window ? (f: () => void) => void requestIdleCallback(f, { timeout: 2500 }) : (f: () => void) => void setTimeout(f, 300);
    idle(() => void this.load());
  }

  private async load(): Promise<void> {
    if (this.loading || this.destroyed) return;
    this.loading = true;
    try {
      const { createRenderer } = await import('./renderer');
      if (this.destroyed) return;
      this.renderer = createRenderer(this.canvas().nativeElement);
    } catch (error) {
      console.warn('NgBastion: the 3D scene could not start, showing the still.', error);
    }
    if (!this.renderer) return this.giveUp();
    this.renderer.setTheme(this.theme());
    this.renderer.resize(this.width);
    this.paint(0);
    this.live.set(true);
    this.schedule();
  }

  /** Back to the still for good: WebGL is missing or its context was lost. */
  private giveUp(): void {
    this.stop();
    this.live.set(false);
    this.sources.forEach((_, i) => this.moveLabel(i, 'none'));
    this.playing.set(false);
    this.controllable.set(false);
  }

  private schedule(): void {
    cancelAnimationFrame(this.raf);
    this.raf = 0;
    if (!this.renderer || !this.playing() || !this.visible || document.hidden) return;
    this.last = performance.now();
    const tick = (now: number) => {
      this.paint(Math.min(0.05, Math.max(0, now - this.last) / 1000));
      this.last = now;
      if (this.playing()) this.raf = requestAnimationFrame(tick);
    };
    this.raf = requestAnimationFrame(tick);
  }

  private paint(dt: number): void {
    if (!this.renderer) return;
    const height = this.width / layout.aspect;
    this.renderer.draw(dt).forEach(([x, y], i) => {
      const s = this.sources[i]!;
      this.moveLabel(i, `${((x - s.x / 100) * this.width).toFixed(1)}px ${((y - s.y / 100) * height).toFixed(1)}px`);
    });
  }

  private moveLabel(i: number, translate: string): void {
    this.labels()[i]!.nativeElement.style.translate = translate;
  }

  private stop(): void {
    if (this.raf) cancelAnimationFrame(this.raf);
    this.cleanup.splice(0).forEach((f) => f());
    this.renderer?.destroy();
    this.renderer = null;
  }
}
