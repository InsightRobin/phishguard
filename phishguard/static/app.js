"use strict";

const form = document.getElementById("check-form");
const input = document.getElementById("url");
const button = document.getElementById("submit");
const resultBox = document.getElementById("result");
const errorBox = document.getElementById("error");

// Build DOM nodes with textContent only - never innerHTML - so a malicious
// URL can't inject markup into the page (XSS).
function el(tag, text, className) {
  const node = document.createElement(tag);
  if (text !== undefined) node.textContent = text;
  if (className) node.className = className;
  return node;
}

function render(data) {
  errorBox.classList.add("hidden");
  resultBox.classList.remove("hidden");
  resultBox.dataset.verdict = data.verdict;

  document.getElementById("verdict").textContent = data.verdict.toUpperCase();
  document.getElementById("score").textContent = data.risk_score;
  document.getElementById("bar-fill").style.width = data.risk_score + "%";

  const reasons = document.getElementById("reasons");
  reasons.replaceChildren();
  if (data.reasons.length === 0) {
    reasons.append(el("li", "No rule-based red flags found."));
  }
  for (const r of data.reasons) {
    const li = el("li");
    li.append(el("span", r.severity, "sev " + r.severity), document.createTextNode(" " + r.message));
    reasons.append(li);
  }

  const details = document.getElementById("details");
  details.replaceChildren();
  for (const [key, value] of Object.entries(data.details)) {
    details.append(el("dt", key.replace(/_/g, " ")), el("dd", value || "-"));
  }
}

function showError(message) {
  resultBox.classList.add("hidden");
  errorBox.textContent = message;
  errorBox.classList.remove("hidden");
}

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  const url = input.value.trim();
  if (!url) return;
  button.disabled = true;
  button.textContent = "Analysing...";
  try {
    const res = await fetch("/api/check", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url }),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || "Request failed");
    render(data);
  } catch (err) {
    showError(err.message);
  } finally {
    button.disabled = false;
    button.textContent = "Analyse";
  }
});

document.querySelectorAll(".chip").forEach((chip) =>
  chip.addEventListener("click", () => {
    input.value = chip.dataset.url;
    form.requestSubmit();
  })
);
