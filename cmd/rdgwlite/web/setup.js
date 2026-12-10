"use strict";

function updateFields(selectID, attribute) {
  const select = document.getElementById(selectID);
  if (!select) return;
  const fields = document.querySelectorAll("[" + attribute + "]");
  const update = () => {
    for (const field of fields) {
      field.hidden = !field.getAttribute(attribute).split(" ").includes(select.value);
    }
  };
  select.addEventListener("change", update);
  update();
}

updateFields("tls-mode", "data-tls-mode");
updateFields("target-mode", "data-target-mode");
