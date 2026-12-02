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

// Shows the shared error page. Only the plain text passed in ever reaches the browser,
// so SQL text, file paths and stack traces stay on the server (SR-09).
function renderErrorPage(response, statusCode, heading, message) {
  response.status(statusCode).render('error', {
    pageTitle: heading,
    statusCode,
    heading,
    message
  });
}

module.exports = {
  RuleError,
  renderErrorPage
};
