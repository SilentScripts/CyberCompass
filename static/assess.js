// Live "X of Y skills rated" counter on the rating form.
// Runs after the page loads (the <script> tag uses `defer`).

(function () {
  const form = document.getElementById("assess-form");
  const counter = document.getElementById("rated-count");
  if (!form || !counter) {
    return; // not on the rating page
  }

  const skills = form.querySelectorAll("fieldset.skill");

  function updateCounter() {
    let rated = 0;
    skills.forEach(function (fieldset) {
      const checked = fieldset.querySelector('input[type="radio"]:checked');
      fieldset.classList.toggle("is-rated", checked !== null);
      if (checked !== null) {
        rated++;
      }
    });
    // textContent (not innerHTML): the browser treats it as plain text, never as HTML.
    counter.textContent = rated + " of " + skills.length + " skills rated";
    counter.classList.toggle("complete", rated === skills.length);
  }

  // One listener on the form catches "change" events from every radio inside it.
  form.addEventListener("change", updateCounter);
  updateCounter(); // correct count when the form is pre-filled (edit mode)
})();
