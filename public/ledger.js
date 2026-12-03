// "Jump to a record" helper for the contributions page.
//
// A treasurer can share a link such as   /contributions#CL-0101   . When the page opens, this
// script reads the record number after the # and highlights the matching row.
//
// !! DELIBERATE WEAKNESS 8 of 9: DOM-based cross-site scripting (XSS) !!
// OWASP Top 10 (2021): A03 Injection. CWE-79.
//
// What is wrong:
//   * window.location.hash is text that the visitor controls. The browser never even sends it
//     to the server, so no server-side check or log can see it.
//   * innerHTML turns that text into real page elements. If the text contains a tag, the
//     browser builds it and runs it.
//
// Try it while signed in, by opening:
//     /contributions#<img src=x onerror="alert(document.cookie)">
// The script runs inside the signed-in page. With the missing HttpOnly flag (weakness 4) it
// can read the session cookie, and with no Content-Security-Policy (weakness 5) nothing blocks it.
//
// The secure version has no script like this. If a page really needed it, the safe way is
// banner.textContent = ...   , which shows the text as plain words and never builds elements from it.
function showRecordFromAddress() {
  const banner = document.getElementById('record-banner');

  if (banner === null) {
    return;
  }

  // Everything after the # in the address bar, with %20 style codes turned back into characters.
  let requested = '';

  try {
    requested = decodeURIComponent(window.location.hash.slice(1));
  } catch (error) {
    return; // a broken code such as %E0%A4%A is simply ignored
  }

  if (requested === '') {
    return;
  }

  // WEAKNESS 8: the visitor's text is written into the page as HTML.
  banner.innerHTML = 'Looking for record ' + requested;
  banner.hidden = false;

  // Highlight any row that mentions the record number. This part is harmless: it only
  // compares text and adds a CSS class.
  const rows = document.querySelectorAll('tbody tr');

  for (const row of rows) {
    if (row.textContent.includes(requested)) {
      row.classList.add('highlighted-row');
    }
  }
}

showRecordFromAddress();
