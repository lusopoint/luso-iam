// asks before submitting a form marked data-confirm="question"
// an inline onsubmit would be blocked by the CSP, so the forms carry the
// question as an attribute and this static script does the asking
document.querySelectorAll("form[data-confirm]").forEach((form) => {
  form.addEventListener("submit", (e) => {
    if (!window.confirm(form.dataset.confirm)) e.preventDefault()
  })
})
