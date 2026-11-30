const ENTER_AFTER_MS = 1_200;
const STAY_MS = 9_000;
const LEAVE_MS = 600;
const QUIET_KEY = 'garrett-data-removal-popup-until';

// How long the note stays away after it was last on screen.
// outcome: 'left' (it went away on its own), 'closed' (the visitor closed it),
// 'clicked' (the visitor followed the link).
// Closed or clicked: away for 24 hours. Left on its own: it may show again on the next page.
function quietMs(outcome) {
  return outcome === 'left' ? 0 : 24 * 60 * 60 * 1000;
}

function buildNote(document, logo, href) {
  const note = document.createElement('aside');
  note.className = 'garrett-removal-popup';
  note.setAttribute('aria-label', 'Agent Garrett data removal ad');
  note.innerHTML = `
    <img width="28" height="28" alt="">
    <div class="garrett-removal-popup-text">
      <small>Ad · Agent Garrett</small>
      <strong>Did you know your data is for sale?</strong>
      <a class="garrett-removal-popup-start" rel="sponsored">Get help today</a>
    </div>
    <button type="button" class="garrett-removal-popup-close" aria-label="Close data removal ad">×</button>`;
  note.querySelector('img').src = logo;
  note.querySelector('a').href = href;
  return note;
}

export function createDataRemovalPopup({document, window, logo, href}) {
  if (window.top !== window) return;

  function quiet() {
    try { return Number(window.localStorage.getItem(QUIET_KEY)) > Date.now(); }
    catch { return true; }
  }

  function show() {
    if (quiet()) return;
    const note = buildNote(document, logo, href);
    let timer = null, gone = false;

    function leave(outcome) {
      if (gone) return;
      gone = true;
      window.clearTimeout(timer);
      try { window.localStorage.setItem(QUIET_KEY, String(Date.now() + quietMs(outcome))); }
      catch { /* storage is off: the note simply shows again next time */ }
      note.classList.remove('is-in');
      window.setTimeout(() => note.remove(), LEAVE_MS);
    }

    const hold = () => window.clearTimeout(timer);
    const release = () => {
      if (gone || note.matches(':hover, :focus-within')) return;
      hold();
      timer = window.setTimeout(() => leave('left'), STAY_MS);
    };

    for (const type of ['pointerenter', 'focusin']) note.addEventListener(type, hold);
    for (const type of ['pointerleave', 'focusout']) note.addEventListener(type, release);
    note.querySelector('button').addEventListener('click', () => leave('closed'));
    note.querySelector('a').addEventListener('click', () => leave('clicked'));

    document.body.append(note);
    // Two frames so the starting position is painted before the slide begins.
    window.requestAnimationFrame(() => window.requestAnimationFrame(() => {
      note.classList.add('is-in');
      release();
    }));
  }

  // Count the entry delay only while the page is actually in view.
  function whenVisible() {
    if (document.visibilityState !== 'visible') return;
    document.removeEventListener('visibilitychange', whenVisible);
    window.setTimeout(show, ENTER_AFTER_MS);
  }
  document.addEventListener('visibilitychange', whenVisible);
  whenVisible();
}

const blogPopup = typeof document !== 'undefined' && document.querySelector('script[data-agent-garrett-popup-logo]');
if (blogPopup) {
  createDataRemovalPopup({
    document,
    window,
    logo: blogPopup.dataset.agentGarrettPopupLogo,
    href: 'https://agent.garrettstimpson.ca/remove',
  });
}
