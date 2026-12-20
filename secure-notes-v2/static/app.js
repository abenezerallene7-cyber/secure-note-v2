// External file so the CSP can forbid inline scripts [C3/C10].
document.addEventListener("submit", function (e) {
  var m = e.target.dataset.confirm;
  if (m && !window.confirm(m)) e.preventDefault();
});
