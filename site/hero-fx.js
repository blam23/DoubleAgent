// Hero animation: data chips fly at the logo. Green ones are pulled into the eye; red ones hit its shield,
// bounce off, fall and fade.
(function () {
  var canvas = document.querySelector(".hero-fx");
  var logo = document.querySelector(".hero-logo");
  if (!canvas || !logo || matchMedia("(prefers-reduced-motion: reduce)").matches) return;
  var ctx = canvas.getContext("2d");
  var RED = "255, 93, 108";
  var GREEN = "63, 214, 164";
  var GOOD = ["01", "10", "0x", "ff", "a3", "7e", "00", "1f", "c4", "3b"];
  var BAD = ["rm", "sh", "$(", "!!", "..", "0x", "sudo", "eval"];
  var FONT = "600 11px ui-monospace, SFMono-Regular, Menlo, Consolas, monospace";
  var W = 0, H = 0, cx = 0, cy = 0, R = 0, dpr = 1;
  var half = 0, rc = 0, margin = 0; // the shield: the logo's rounded square, turned 45 degrees, grown by a margin
  var packets = [], ripples = [], sparks = [], pings = [], flash = 0;
  var visible = true, last = 0, nextSpawn = 0;

  // A ring laid over the logo's iris (a circle of r=49 in the 512px icon) that pings when it swallows a green chip.
  var iris = document.createElement("div");
  iris.className = "hero-iris";
  canvas.parentElement.appendChild(iris);

  function resize() {
    var hero = canvas.parentElement.getBoundingClientRect();
    var l = logo.getBoundingClientRect();
    dpr = Math.min(window.devicePixelRatio || 1, 2);
    W = hero.width; H = hero.height;
    canvas.width = Math.round(W * dpr); canvas.height = Math.round(H * dpr);
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    cx = l.left - hero.left + l.width / 2;
    cy = l.top - hero.top + l.height / 2;
    R = l.width * 0.64;
    var k = l.width / 512; // the icon is drawn on a 512 grid: a square of half-side 181 with corner radius ~40
    half = 181 * k; rc = 40 * k; margin = 24 * k;
    var d = l.width * (98 / 512);
    iris.style.width = iris.style.height = d + "px";
    iris.style.left = cx - d / 2 + "px";
    iris.style.top = cy - d / 2 + "px";
    ctx.font = FONT;
  }

  // How busy it is: sparse on phones, busy on wide screens.
  // Signed distance from (x, y) to the logo's outline (negative inside): a rounded square turned 45 degrees.
  function sd(x, y) {
    var dx = x - cx, dy = y - cy, u = (dx + dy) * Math.SQRT1_2, v = (dy - dx) * Math.SQRT1_2, b = half - rc;
    var qx = Math.abs(u) - b, qy = Math.abs(v) - b;
    return Math.hypot(Math.max(qx, 0), Math.max(qy, 0)) + Math.min(Math.max(qx, qy), 0) - rc;
  }

  // The shield outline, grown by off pixels beyond the margin.
  function shieldPath(off) {
    var h = half + margin + off, r = rc + margin + off;
    ctx.save();
    ctx.translate(cx, cy); ctx.rotate(Math.PI / 4);
    ctx.beginPath();
    if (ctx.roundRect) ctx.roundRect(-h, -h, 2 * h, 2 * h, r); else ctx.rect(-h, -h, 2 * h, 2 * h);
    ctx.restore();
  }

  function density() { return W < 600 ? 0.4 : W < 1000 ? 0.9 : W < 1400 ? 1.8 : 2.4; }

  function rand(a, b) { return a + Math.random() * (b - a); }
  function pick(list) { return list[Math.floor(Math.random() * list.length)]; }

  function spawn() {
    var dir = Math.random() < 0.5 ? 1 : -1;
    var red = Math.random() < 0.5;
    var y = cy + rand(-R * 0.62, R * 0.62);
    var speed = rand(900, 1400) * (W < 700 ? 0.7 : 1);
    var label = pick(GOOD); // every chip looks harmless until it reaches the shield
    ctx.font = FONT;
    var w = Math.ceil(ctx.measureText(label).width) + 10;
    packets.push({
      x: dir > 0 ? -30 : W + 30, y: y, vx: dir * speed, vy: (cy - y) * 0.05,
      w: w, h: 17, label: label, red: red, revealed: false, bounced: false, life: 0, alpha: 1, rot: 0, vr: 0, scale: 1,
    });
  }

  function hit(p) {
    // the surface normal at the contact point, from the gradient of the distance field
    var gx = sd(p.x + 1, p.y) - sd(p.x - 1, p.y), gy = sd(p.x, p.y + 1) - sd(p.x, p.y - 1), d = Math.hypot(gx, gy) || 1;
    var nx = gx / d, ny = gy / d;
    var dot = p.vx * nx + p.vy * ny;
    p.vx = (p.vx - 2 * dot * nx) * 0.35 + nx * 260;
    p.vy = (p.vy - 2 * dot * ny) * 0.35 + ny * 260 - 360;
    p.vr = rand(-9, 9);
    p.bounced = true;
    p.revealed = true; // outed: turns red, and its true contents show
    p.label = pick(BAD);
    ctx.font = FONT;
    p.w = Math.ceil(ctx.measureText(p.label).width) + 10;
    ripples.push({ x: p.x, y: p.y, age: 0 });
    for (var i = 0; i < 6; i++) {
      var a = Math.atan2(ny, nx) + rand(-1, 1);
      sparks.push({ x: p.x, y: p.y, vx: Math.cos(a) * rand(120, 400), vy: Math.sin(a) * rand(120, 400) - 40, age: 0, rot: rand(0, 3) });
    }
  }

  function step(dt) {
    for (var i = packets.length - 1; i >= 0; i--) {
      var p = packets[i];
      p.x += p.vx * dt; p.y += p.vy * dt;
      if (p.bounced) {
        p.vy += 1800 * dt; p.rot += p.vr * dt; p.life += dt;
        p.alpha = Math.max(0, 1 - p.life / 0.8);
        if (p.alpha <= 0 || p.y > H + 20) packets.splice(i, 1);
      } else {
        var dx = cx - p.x, dy = cy - p.y, d = Math.hypot(dx, dy) || 1;
        if (p.red) {
          if (sd(p.x + Math.sign(p.vx) * p.w / 2, p.y) <= margin + p.h / 2) hit(p);
        } else if (d < R * 3) {
          // green is let in: it speeds up and flies straight into the eye, shrinking as it goes
          var spd = Math.max(Math.hypot(p.vx, p.vy), 700) * (1 + dt * 2), k = 1 - Math.exp(-dt * 9);
          p.vx += (dx / d * spd - p.vx) * k;
          p.vy += (dy / d * spd - p.vy) * k;
          p.scale = Math.max(0.2, Math.min(1, d / (R * 0.8)));
          if (d < 22) { pings.push({ age: 0 }); flash = Math.min(1, flash + 0.7); packets.splice(i, 1); continue; }
        }
        if (p.x < -60 || p.x > W + 60) packets.splice(i, 1);
      }
    }
    flash = Math.max(0, flash - dt * 4.5);
    iris.style.opacity = flash * 0.55;
    iris.style.transform = "scale(" + (1 + flash * 0.25) + ")";
    for (i = pings.length - 1; i >= 0; i--) { pings[i].age += dt; if (pings[i].age > 0.45) pings.splice(i, 1); }
    for (i = ripples.length - 1; i >= 0; i--) { ripples[i].age += dt; if (ripples[i].age > 0.7) ripples.splice(i, 1); }
    for (i = sparks.length - 1; i >= 0; i--) {
      var s = sparks[i]; s.age += dt; s.rot += dt * 10; s.vy += 500 * dt; s.x += s.vx * dt; s.y += s.vy * dt;
      if (s.age > 0.45) sparks.splice(i, 1);
    }
  }

  function chip(p, c) {
    var w = p.w * p.scale, h = p.h * p.scale;
    ctx.save();
    ctx.translate(p.x, p.y); ctx.rotate(p.rot);
    ctx.globalAlpha = p.alpha;
    ctx.beginPath();
    if (ctx.roundRect) ctx.roundRect(-w / 2, -h / 2, w, h, 4 * p.scale); else ctx.rect(-w / 2, -h / 2, w, h);
    ctx.fillStyle = "rgba(" + c + ", .16)"; ctx.fill();
    ctx.lineWidth = 1.25; ctx.strokeStyle = "rgba(" + c + ", .95)"; ctx.stroke();
    if (p.scale > 0.55) {
      ctx.font = FONT; ctx.textAlign = "center"; ctx.textBaseline = "middle";
      ctx.fillStyle = "rgb(" + c + ")";
      ctx.fillText(p.label, 0, 0.5);
    }
    ctx.restore();
  }

  function draw() {
    ctx.clearRect(0, 0, W, H);
    // the shield: barely there until something hits it
    ctx.lineWidth = 1.5;
    ctx.strokeStyle = "rgba(" + GREEN + ", .12)";
    shieldPath(0); ctx.stroke();
    ripples.forEach(function (r) {
      var t = r.age / 0.7;
      // the outline lights up around the point of impact
      ctx.save();
      ctx.beginPath(); ctx.arc(r.x, r.y, 45 + t * 40, 0, Math.PI * 2); ctx.clip();
      ctx.lineWidth = 3 * (1 - t) + 1;
      ctx.strokeStyle = "rgba(" + RED + "," + (0.9 * (1 - t)) + ")";
      shieldPath(t * 5); ctx.stroke();
      ctx.restore();
    });
    pings.forEach(function (q) {
      var t = q.age / 0.45;
      ctx.lineWidth = 2 * (1 - t) + 0.5;
      ctx.strokeStyle = "rgba(" + GREEN + "," + (0.8 * (1 - t)) + ")";
      ctx.beginPath(); ctx.arc(cx, cy, 14 + t * 34, 0, Math.PI * 2); ctx.stroke();
    });
    packets.forEach(function (p) {
      var c = p.revealed ? RED : GREEN;
      if (!p.bounced) {
        // three crisp speed lines behind the chip
        var sp = Math.hypot(p.vx, p.vy) || 1, ux = p.vx / sp, uy = p.vy / sp, len = Math.min(70, sp * 0.05);
        ctx.lineWidth = 1.25; ctx.lineCap = "butt";
        for (var j = -1; j <= 1; j++) {
          var ox = -uy * j * 5 * p.scale, oy = ux * j * 5 * p.scale, l = len * (j === 0 ? 1 : 0.6) * p.scale;
          var sx = p.x - ux * p.w * 0.5 * p.scale + ox, sy = p.y - uy * p.w * 0.5 * p.scale + oy;
          ctx.strokeStyle = "rgba(" + c + ", " + (j === 0 ? 0.5 : 0.3) + ")";
          ctx.beginPath(); ctx.moveTo(sx, sy); ctx.lineTo(sx - ux * l, sy - uy * l); ctx.stroke();
        }
      }
      chip(p, c);
    });
    sparks.forEach(function (s) {
      ctx.save();
      ctx.translate(s.x, s.y); ctx.rotate(s.rot);
      ctx.fillStyle = "rgba(" + RED + "," + (1 - s.age / 0.45) + ")";
      ctx.fillRect(-1.5, -1.5, 3, 3);
      ctx.restore();
    });
  }

  function frame(t) {
    if (!visible) { last = 0; return; }
    var dt = last ? Math.min((t - last) / 1000, 0.05) : 0;
    last = t;
    if (t >= nextSpawn && packets.length < 70 * density()) { spawn(); nextSpawn = t + rand(70, 190) / density(); }
    step(dt); draw();
    requestAnimationFrame(frame);
  }

  resize();
  addEventListener("resize", resize);
  if (window.ResizeObserver) new ResizeObserver(resize).observe(canvas.parentElement);
  new IntersectionObserver(function (e) {
    var was = visible; visible = e[0].isIntersecting;
    if (visible && !was) requestAnimationFrame(frame);
  }).observe(canvas.parentElement);
  requestAnimationFrame(frame);
})();
