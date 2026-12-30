document.addEventListener('htmx:beforeRequest', () => {
  const error = document.querySelector('#request-error');
  if (error) {
    error.hidden = true;
    error.textContent = '';
  }
});

for (const event of ['htmx:responseError', 'htmx:sendError', 'htmx:timeout']) {
  document.addEventListener(event, () => {
    const error = document.querySelector('#request-error');
    if (error) {
      error.textContent = 'Unable to reach the watchdog service. Please try again.';
      error.hidden = false;
    }
  });
}

function syncWizardInputs() {
  for (const target of document.querySelectorAll('[data-sync-from]')) {
    const source = document.getElementById(target.getAttribute('data-sync-from'));
    if (source && 'value' in source) target.value = source.value;
  }
  for (const target of document.querySelectorAll('[data-sync-checkbox]')) {
    const source = document.getElementById(target.getAttribute('data-sync-checkbox'));
    if (source && 'checked' in source) target.value = source.checked ? 'true' : '';
  }
}

document.addEventListener('htmx:configRequest', syncWizardInputs);
document.addEventListener('submit', syncWizardInputs);

document.addEventListener('input', (event) => {
  const input = event.target;
  if (!(input instanceof HTMLInputElement)) return;
  const listId = input.getAttribute('data-filter-list');
  if (!listId) return;
  const list = document.getElementById(listId);
  if (!list) return;
  const query = input.value.trim().toLowerCase();
  for (const item of list.querySelectorAll('[data-filter-text]')) {
    const hay = (item.getAttribute('data-filter-text') || '').toLowerCase();
    item.hidden = query !== '' && !hay.includes(query);
  }
});

document.addEventListener('change', (event) => {
  const el = event.target;
  if (!(el instanceof HTMLInputElement)) return;
  const targetId = el.getAttribute('data-fill-target');
  if (!targetId) return;
  const target = document.getElementById(targetId);
  if (target && 'value' in target) target.value = el.value;
});

document.addEventListener('click', async (event) => {
  const button = event.target instanceof Element ? event.target.closest('[data-copy-target]') : null;
  if (!(button instanceof HTMLButtonElement)) return;
  const el = document.getElementById(button.getAttribute('data-copy-target') || '');
  if (!el) return;
  const original = button.textContent;
  try {
    await navigator.clipboard.writeText(el.textContent || '');
    button.textContent = 'Copied';
  } catch {
    button.textContent = 'Select & copy';
  }
  window.setTimeout(() => {
    button.textContent = original;
  }, 1600);
});