// A RuleError is thrown when a request breaks a business rule, for example editing a
// voided contribution or saving from an out-of-date form. Routes catch it and show a
// friendly message. Anything else that gets thrown is treated as an unexpected failure.
class RuleError extends Error {
  constructor(code, message) {
    super(message || code);
    this.name = 'RuleError';
    this.code = code;
  }
}

// Shows the shared error page.
// !! DELIBERATE WEAKNESS 3 of 9: verbose error messages !!
// OWASP Top 10 (2021): A05 Security Misconfiguration. CWE-209 (error message with sensitive
// information). This version can also show technical "details" to the visitor. The secure
// version only ever shows the short plain text, so SQL text, file paths and stack traces stay
// on the server (SR-09).
function renderErrorPage(response, statusCode, heading, message, details) {
  response.status(statusCode).render('error', {
    pageTitle: heading,
    statusCode,
    heading,
    message,
    details
  });
}

module.exports = {
  RuleError,
  renderErrorPage
};
