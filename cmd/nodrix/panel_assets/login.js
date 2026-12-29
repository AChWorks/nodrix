"use strict";
const root = document.documentElement;
try {
  const theme = localStorage.getItem("nodrix-theme");
  if (theme === "light" || theme === "dark") root.dataset.theme = theme;
} catch (_) {}

document.getElementById("panel-error")?.focus();
const password = document.querySelector("#pw");
const eye = document.querySelector("#eye");
eye.parentElement.hidden = false;
eye.checked = false;
eye.addEventListener("change", () => {
  password.type = eye.checked ? "text" : "password";
});
function maskPassword() {
  eye.checked = false;
  password.type = "password";
}
password.form.addEventListener("submit", maskPassword);
window.addEventListener("pagehide", maskPassword);
for (const field of document.querySelectorAll(".field")) {
  field.addEventListener("click", event => {
    if (event.target === field || event.target.closest("svg") && !event.target.closest(".reveal")) {
      field.querySelector("input").focus();
    }
  });
}

// Draw only on load and theme changes. No animation loop or external asset.
function drawNetwork() {
  const canvas = document.querySelector("canvas");
  const ctx = canvas.getContext("2d");
  if (!ctx) return;
  canvas.parentElement.hidden = false;
  const light = root.dataset.theme === "light";
  ctx.clearRect(0, 0, canvas.width, canvas.height);
  ctx.globalCompositeOperation = light ? "source-over" : "lighter";
  const gradient = ctx.createLinearGradient(200, 100, 1200, 1270);
  const palette = light ? ["#007a7e", "#00a68e", "#2745ac"] : ["#78ffda", "#00ffbe", "#3261ef"];
  palette.forEach((color, i) => gradient.addColorStop(i / 2, color));
  ctx.strokeStyle = gradient;
  const tau = Math.PI * 2;
  for (let i = 0; i < 150; i++) {
    const a = tau * i / 150;
    ctx.beginPath();
    for (let j = 0; j <= 480; j++) {
      const t = tau * j / 480;
      const r = 365 + 104 * Math.cos(3*t + .8) + 115 * Math.cos(a + 2*t);
      const z = 155 * Math.sin(3*t + .8) + 110 * Math.sin(a + 2*t);
      const x = r * Math.cos(t), y = r * Math.sin(t) * .82 + z * .56;
      ctx.lineTo(700 + x*.92 - y*.39, 700 + x*.39 + y*.92);
    }
    ctx.globalAlpha = .14 + .28 * (.5 + .5 * Math.cos(3*a));
    ctx.lineWidth = i % 12 ? 1.25 : 2.8;
    ctx.stroke();
  }
}
const themeButton = document.querySelector("#theme");
themeButton.hidden = false;
themeButton.addEventListener("click", () => {
  root.dataset.theme = root.dataset.theme === "light" ? "dark" : "light";
  try { localStorage.setItem("nodrix-theme", root.dataset.theme); } catch (_) {}
  drawNetwork();
});
drawNetwork();
