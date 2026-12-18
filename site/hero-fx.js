// Hero animation: data chips fly at the logo. Green ones are pulled into the eye; red ones hit its shield,
// bounce off, fall and fade.
(function () {
  var canvas = document.querySelector(".hero-fx");
  var logo = document.querySelector(".hero-logo");
  if (!canvas || !logo || matchMedia("(prefers-reduced-motion: reduce)").matches) return;
  var ctx = canvas.getContext("2d");
  var RED = "255, 93, 108";
  var GREEN = "63, 214, 164";
  var WHITE = "255, 255, 255";
  var GREY = [150, 160, 172], RGB_RED = [255, 93, 108], RGB_GREEN = [63, 214, 164];
  // Chips start grey, and take their colour (green or red) as they are judged.
  function mix(a, b, t) {
    t = Math.max(0, Math.min(1, t));
    return Math.round(a[0] + (b[0] - a[0]) * t) + ", " + Math.round(a[1] + (b[1] - a[1]) * t) + ", " + Math.round(a[2] + (b[2] - a[2]) * t);
  }
  var GOOD = ["01", "10", "0x", "ff", "a3", "7e", "00", "1f", "c4", "3b"];
  var BAD = ["rm", "sh", "$(", "!!", "..", "0x", "sudo", "eval"];
  var FONT = "600 11px ui-monospace, SFMono-Regular, Menlo, Consolas, monospace";
  var W = 0, H = 0, cx = 0, cy = 0, R = 0, dpr = 1;
  var half = 0, rc = 0, margin = 0; // the shield: the logo's rounded square, turned 45 degrees, grown by a margin
  var packets = [], ripples = [], sparks = [], pings = [], flash = 0;
  var heroVisible = true, last = 0, nextSpawn = 0, running = false, tt = 0;
  // On wide pages the logo itself leaves the hero as you scroll and settles in the left margin, hovering there, with the chips
  // still coming in from both sides. The hero logo keeps its space (hidden) and a fixed copy takes its place.
  var home = canvas.parentElement, content = document.querySelector(".layout .content");
  var docked = false, gutter = 0, gutterR = 0, size = 0, bx = null, by = 0, px = null, py = 0, side = 0, nextFlip = 0;
  var dock = document.createElement("div"), dockImg = document.createElement("img");
  dock.className = "hero-dock"; dockImg.src = logo.currentSrc || logo.src; dockImg.alt = ""; dock.setAttribute("aria-hidden", "true");
  dock.appendChild(dockImg);

  // A ring laid over the logo's iris (a circle of r=49 in the 512px icon) that pings when it swallows a green chip.
  var iris = document.createElement("div");
  iris.className = "hero-iris";
  home.appendChild(iris);

  function resize() {
    dpr = Math.min(window.devicePixelRatio || 1, 2);
    var l = logo.getBoundingClientRect();
    size = l.width;
    if (docked) {
      W = document.documentElement.clientWidth; H = innerHeight;
      bx = null; by = H * 0.42;
      dock.style.width = dock.style.height = size + "px";
    } else {
      var hr = home.getBoundingClientRect();
      W = hr.width; H = hr.height;
      cx = l.left - hr.left + l.width / 2;
      cy = l.top - hr.top + l.height / 2;
    }
    canvas.width = Math.round(W * dpr); canvas.height = Math.round(H * dpr);
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    R = size * 0.64;
    var k = size / 512; // the icon is drawn on a 512 grid: a square of half-side 181 with corner radius ~40
    half = 181 * k; rc = 40 * k; margin = 24 * k;
    var d = size * (98 / 512);
    iris.style.width = iris.style.height = d + "px";
    placeIris();
    ctx.font = FONT;
  }

  function placeIris() {
    var d = parseFloat(iris.style.width) || 0;
    iris.style.left = cx - d / 2 + "px";
    iris.style.top = cy - d / 2 + "px";
  }

  // Dock only when the screen is wide and the margin beside the content has room for the logo and its shield.
  function wantDock() {
    if (!content || innerWidth < 1260) return false;
    var r = content.getBoundingClientRect();
    gutter = r.left; gutterR = document.documentElement.clientWidth - r.right;
    return Math.min(gutter, gutterR) >= logo.offsetWidth * 1.25;
  }

  function update() {
    var want = wantDock();
    if (want !== docked) {
      docked = want; px = null;
      packets.length = ripples.length = sparks.length = pings.length = 0; flash = 0;
      if (docked) { document.body.appendChild(canvas); document.body.appendChild(dock); document.body.appendChild(iris); }
      else { home.insertBefore(canvas, home.firstChild); home.appendChild(iris); dock.remove(); }
      canvas.classList.toggle("docked", docked); iris.classList.toggle("docked", docked);
      logo.style.visibility = docked ? "hidden" : "";
    }
    resize();
    start();
  }

  function active() { return heroVisible || docked; }
  function start() { if (!running && active()) { running = true; last = 0; requestAnimationFrame(frame); } }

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
      w: w, h: 17, label: label, red: red, revealed: false, bounced: false, life: 0, tint: 0, alpha: 1, rot: 0, vr: 0, scale: 1,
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
    tt += dt;
    if (docked) {
      // the logo eases from where the page puts it to the left margin as you scroll, then hovers there
      var l = logo.getBoundingClientRect(), nx = l.left + l.width / 2, ny = l.top + l.height / 2;
      var e = Math.max(0, Math.min(1, scrollY / 360)); e = e * e * (3 - 2 * e);
      // now and then it crosses the page to the other margin, slowly
      var sx = side ? W - gutterR / 2 : gutter / 2;
      if (bx === null) { bx = sx; nextFlip = tt + rand(10, 20); }
      else bx += (sx - bx) * (1 - Math.exp(-dt * 1.4));
      if (e > 0.99 && tt > nextFlip) { side = 1 - side; nextFlip = tt + rand(10, 20); }
      var tx = nx + (bx - nx) * e + Math.sin(tt * 0.55) * 6 * e, ty = ny + (by - ny) * e + Math.sin(tt * 0.8) * 9 * e;
      if (px === null) { px = tx; py = ty; }
      else { var f = 1 - Math.exp(-dt * 12); px += (tx - px) * f; py += (ty - py) * f; }
      cx = px; cy = py;
      dock.style.transform = "translate3d(" + (cx - size / 2) + "px," + (cy - size / 2) + "px,0)";
      placeIris();
    }
    for (var i = packets.length - 1; i >= 0; i--) {
      var p = packets[i];
      if (p.bounced) {
        p.x += p.vx * dt; p.y += p.vy * dt;
        p.vy += 1800 * dt; p.rot += p.vr * dt; p.life += dt; p.tint = p.life / 0.18;
        p.alpha = Math.max(0, 1 - p.life / 0.8);
        if (p.alpha <= 0 || p.y > H + 20) packets.splice(i, 1);
        continue;
      }
      // Nothing flies past: every chip is steered at the logo (even while it moves), so it is either let in or knocked back.
      var dx = cx - p.x, dy = cy - p.y, d = Math.hypot(dx, dy) || 1;
      if (Math.abs(dx) > 4) p.vx = Math.sign(dx) * Math.abs(p.vx);
      var tgo = Math.max(Math.abs(dx) / (Math.abs(p.vx) || 1), 0.08);
      p.vy += (dy / tgo - p.vy) * (1 - Math.exp(-dt * 8));
      if (!p.red && d < R * 3) {
        // green is let in: it speeds up and flies straight into the eye, shrinking as it goes
        var spd = Math.max(Math.hypot(p.vx, p.vy), 700) * (1 + dt * 2), k = 1 - Math.exp(-dt * 9);
        p.vx += (dx / d * spd - p.vx) * k;
        p.vy += (dy / d * spd - p.vy) * k;
        p.scale = Math.max(0.2, Math.min(1, d / (R * 0.8)));
        p.tint = 1 - (d - R * 1.1) / (R * 1.4); // fades to green on the way in
      }
      // move in small sub-steps so a fast chip can't skip over the shield or the eye
      var n = Math.max(1, Math.ceil(Math.hypot(p.vx, p.vy) * dt / 8)), eaten = false;
      for (var q = 0; q < n && !eaten && !p.bounced; q++) {
        p.x += p.vx * dt / n; p.y += p.vy * dt / n;
        if (p.red) {
          if (sd(p.x + Math.sign(p.vx) * p.w / 2, p.y) <= margin + p.h / 2) hit(p);
        } else if (Math.hypot(cx - p.x, cy - p.y) < 22) {
          pings.push({ age: 0 }); flash = Math.min(1, flash + 0.7); eaten = true;
        }
      }
      if (eaten) packets.splice(i, 1);
      else if (!p.bounced && (p.x < -200 || p.x > W + 200)) packets.splice(i, 1);
    }
    flash = Math.max(0, flash - dt * 4.5);
    iris.style.opacity = flash * 0.55;
    iris.style.transform = "scale(" + (1 + flash * 0.25) + ")";
    for (i = pings.length - 1; i >= 0; i--) { pings[i].age += dt; if (pings[i].age > 0.45) pings.splice(i, 1); }
    for (i = ripples.length - 1; i >= 0; i--) { ripples[i].age += dt; if (ripples[i].age > 0.45) ripples.splice(i, 1); }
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
      var t = r.age / 0.45;
      // the outline lights up around the point of impact
      ctx.save();
      ctx.beginPath(); ctx.arc(r.x, r.y, 45 + t * 40, 0, Math.PI * 2); ctx.clip();
      ctx.lineWidth = 2 * (1 - t) + 0.5;
      ctx.strokeStyle = "rgba(" + WHITE + "," + (0.8 * (1 - t)) + ")";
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
      var c = mix(GREY, p.red ? RGB_RED : RGB_GREEN, p.tint);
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
      ctx.fillStyle = "rgba(" + WHITE + "," + (0.9 * (1 - s.age / 0.45)) + ")";
      ctx.fillRect(-1.5, -1.5, 3, 3);
      ctx.restore();
    });
  }

  function frame(t) {
    if (!active()) { running = false; last = 0; return; }
    var dt = last ? Math.min((t - last) / 1000, 0.05) : 0;
    last = t;
    if (t >= nextSpawn && packets.length < 70 * density()) { spawn(); nextSpawn = t + rand(70, 190) / density(); }
    step(dt); draw();
    requestAnimationFrame(frame);
  }

  addEventListener("resize", update);
  if (window.ResizeObserver) new ResizeObserver(function () { if (!docked) resize(); }).observe(home);
  new IntersectionObserver(function (e) { heroVisible = e[0].isIntersecting; start(); }).observe(home);
  update();
})();
