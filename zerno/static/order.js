const form = document.querySelector("[data-unit-price]");
const quantity = form.elements.quantity;
const totalRow = form.querySelector("[data-total-row]");
const total = totalRow.querySelector("output");
const format = new Intl.NumberFormat("ru-RU", {
  style: "currency",
  currency: "RUB",
  maximumFractionDigits: 0,
});

function updateTotal() {
  const count = quantity.valueAsNumber;
  const valid = Number.isInteger(count) && count >= Number(quantity.min) && count <= Number(quantity.max);
  totalRow.hidden = !valid;
  total.value = valid ? format.format(count * Number(form.dataset.unitPrice)) : "";
}

quantity.addEventListener("input", updateTotal);
updateTotal();
