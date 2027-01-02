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

// Orthographic projection of a tilted latitude grid. The illustration is
// decorative and static, including on reduced-motion and low-power devices.
const preference = matchMedia("(prefers-color-scheme: dark)");
function isDark() {
  return root.dataset.theme === "dark" || (!root.dataset.theme && preference.matches);
}
function drawNetwork() {
  const canvas = document.querySelector("canvas");
  const ctx = canvas.getContext("2d");
  if (!ctx) return;
  canvas.parentElement.hidden = false;
  const dark = isDark();
  const green = dark ? "#41e0bc" : "#087565";
  const blue = dark ? "#93adff" : "#5364db";
  const tau = 2 * Math.PI, radius = 220;
  ctx.save();
  ctx.clearRect(0,0,canvas.width,canvas.height);
  ctx.translate(610,610);
  ctx.scale(2,2);
  function disk(x,y,r,color) {
    ctx.fillStyle = color;
    ctx.beginPath();
    ctx.arc(x,y,r,0,tau);
    ctx.fill();
  }
  const glow = ctx.createRadialGradient(0,0,0,0,0,300);
  glow.addColorStop(0,dark ? "#1cc7aa40" : "#12a58e38");
  glow.addColorStop(.73,dark ? "#1cc7aa24" : "#12a58e20");
  glow.addColorStop(1,"#12a58e00");
  disk(0,0,300,glow);
  ctx.strokeStyle = green;
  ctx.globalAlpha = .22;
  ctx.setLineDash([2,8]);
  ctx.beginPath(); ctx.arc(0,0,268,0,tau); ctx.stroke();
  ctx.setLineDash([]);
  const grid = [];
  for (let row=0; row<=16; row++) {
    const lat = (row-8)*Math.PI/16;
    const line = [];
    for (let col=0; col<32; col++) {
      const lng = col*tau/32 + .12;
      const x = radius*Math.cos(lat)*Math.sin(lng);
      const y = radius*Math.sin(lat), z = radius*Math.cos(lat)*Math.cos(lng);
      const v = y*Math.cos(.19)-z*Math.sin(.19);
      line.push({x:x*Math.cos(.55)+v*Math.sin(.55),y:v*Math.cos(.55)-x*Math.sin(.55),z:y*Math.sin(.19)+z*Math.cos(.19)});
    }
    grid.push(line);
  }
  function edge(p,q) {
    ctx.beginPath(); ctx.moveTo(p.x,p.y); ctx.lineTo(q.x,q.y); ctx.stroke();
  }
  grid.forEach((line,i)=>line.forEach((p,j)=>{
    ctx.globalAlpha = p.z>0 ? .26 : .095;
    ctx.lineWidth = .8;
    edge(p,line[(j+1)%line.length]);
    if (i) edge(p,grid[i-1][j]);
    ctx.globalAlpha=p.z>0?.85:.25;
    if (i && i<16) disk(p.x,p.y,p.z>0 ? 2+p.z/200 : 1.7,green);
  }));
  const route = [[-149,-107],[4,-159],[167,-65],[56,72],[-83,150],[-170,31]];
  route.forEach(([x,y],i)=>{
    const [a,b] = route[(i+1)%route.length];
    ctx.globalAlpha=.65; ctx.strokeStyle=i===2 || i===5 ? blue : green; ctx.lineWidth=1.6;
    ctx.beginPath();ctx.moveTo(x,y);ctx.quadraticCurveTo((x+a)*.27,(y+b)*.27,a,b);ctx.stroke();
  });
  route.forEach(([x,y],i)=>{
    const ink = i===2 || i===5 ? blue : green;
    ctx.globalAlpha=.15; disk(x,y,17,ink);
    ctx.globalAlpha=1; disk(x,y,11,dark ? "#102534":"white");disk(x,y,6.5,ink);
  });
  ctx.restore();
}
preference.addEventListener("change",drawNetwork);
const themeButton = document.querySelector("#theme");
themeButton.hidden = false;
themeButton.addEventListener("click", () => {
  root.dataset.theme = isDark() ? "light" : "dark";
  try { localStorage.setItem("nodrix-theme", root.dataset.theme); } catch (_) {}
  drawNetwork();
});
drawNetwork();
