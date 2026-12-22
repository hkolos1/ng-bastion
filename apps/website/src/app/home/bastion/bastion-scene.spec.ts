import { TestBed } from '@angular/core/testing';
import { BastionScene } from './bastion-scene';

describe('BastionScene', () => {
  // jsdom has neither matchMedia nor WebGL: the same situation as a browser without WebGL 2.
  it('shows the still, real source labels and the legend, and no dead play button, without WebGL', async () => {
    const fixture = TestBed.createComponent(BastionScene);
    await fixture.whenStable();
    const el = fixture.nativeElement as HTMLElement;
    expect(el.querySelector('.bastion-still')).not.toBeNull();
    expect(el.querySelector('.bastion-stage')!.classList).not.toContain('live');
    expect(el.querySelector('canvas')!.getAttribute('aria-hidden')).toBe('true');
    expect(Array.from(el.querySelectorAll('.bastion-sources li')).map((l) => l.textContent)).toEqual(['URL parameter', 'Window message', 'HTTP response']);
    expect(el.querySelectorAll('.bastion-legend li')).toHaveLength(3);
    expect(el.querySelector('button')).toBeNull();
    fixture.destroy();
  });
});
