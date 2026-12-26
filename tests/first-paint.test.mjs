import test from 'node:test';
import assert from 'node:assert/strict';
import {access, readFile} from 'node:fs/promises';

const read = path => readFile(new URL(path, import.meta.url), 'utf8');

test('text is never drawn in a fallback face first, and the first faces load with the styles', async () => {
  const [styles, layout] = await Promise.all([read('../assets/css/style.scss'), read('../_layouts/default.html')]);
  const faces = styles.match(/@font-face \{[^}]*url\([^}]*\}/g);
  assert.ok(faces.length >= 5);
  for (const face of faces) assert.match(face, /font-display: block;/);
  const first = layout.match(/first_fonts = "([^"]+)"/)[1].split(',');
  assert.equal(first.length, 5);
  for (const name of first) {
    assert.ok(styles.includes(`url('/assets/fonts/${name}.woff2')`), `${name} is a face in the stylesheet`);
    await access(new URL(`../assets/fonts/${name}.woff2`, import.meta.url));
  }
  assert.ok(layout.indexOf('first_fonts') > layout.indexOf('assets/css/color-mode.css'), 'the styles are requested before the fonts');
  // Until a font arrives its lines are laid out with a fallback of the same weight, so nothing moves when it does.
  for (const weight of ['400', '700', '900']) assert.ok(styles.includes(`font-family: 'Geist Fallback'; font-weight: ${weight};`));
  // A width in ch follows whichever font is loaded. Only the copy button, set in the fixed-width face, keeps one.
  const experience = await read('../assets/css/experience.css');
  assert.deepEqual((styles + experience).match(/[\d.]+ch\b/g), ['6ch']);
});

test('the background, the header mark and the article promotion are in the markup, not added over a painted page', async () => {
  const [layout, post] = await Promise.all([read('../_layouts/default.html'), read('../_layouts/post.html')]);
  const background = layout.indexOf('include digital-storm.html');
  assert.ok(background > layout.indexOf('<body>') && background < layout.indexOf('class="site-header"'));
  assert.match(layout, /assets\/js\/digital-storm\.js/);
  assert.match(layout, /<img src="\{\{ '\/assets\/img\/agent-garrett-logo-144\.webp' \| relative_url \}\}" alt="" width="44" height="44"/);
  await access(new URL('../assets/img/agent-garrett-logo-144.webp', import.meta.url));
  assert.match(post, /split: '<\/p>'/);
  assert.ok(post.indexOf('include removal-ad.html') < post.indexOf('paragraphs[0].after(ad)'));
});
