// ui/scene3d.js — Compact Three.js r128 interactive 3D IAM graph engine
const Scene3D = (() => {
  let host, labelsEl, scene, cam, renderer, group, ok = false;
  let nodes3D = new Map(), pulseDots = [], showLabels = true, autoSpin = true;
  let sph = { th: 0.65, ph: 1.05, r: 22 }, target = new THREE.Vector3(), goal = null;
  let drag = null, onPick = () => {};
  const ray = new THREE.Raycaster(), ptr = new THREE.Vector2();
  const C = { user: 0x38bdf8, role: 0x818cf8, admin: 0xf43f5e, hot: 0xff3b5c, edge: 0x475569, pass: 0xf59e0b };

  function init(container, labelLayer, pickCb) {
    host = container; labelsEl = labelLayer; onPick = pickCb;
    try {
      renderer = new THREE.WebGLRenderer({ antialias: true, alpha: true });
    } catch {
      host.innerHTML = '<div class="webgl-err">WebGL is disabled or unavailable in this browser. Findings are still fully interactive in the panel.</div>';
      return;
    }
    ok = true;
    scene = new THREE.Scene();
    scene.fog = new THREE.FogExp2(0x070b14, 0.014);
    cam = new THREE.PerspectiveCamera(46, host.clientWidth / Math.max(host.clientHeight, 1), 0.1, 200);
    renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));
    renderer.setSize(host.clientWidth, host.clientHeight);
    host.appendChild(renderer.domElement);

    scene.add(new THREE.AmbientLight(0xdbeafe, 0.75));
    const key = new THREE.DirectionalLight(0xffffff, 0.9); key.position.set(12, 20, 14); scene.add(key);
    const rim = new THREE.PointLight(0x38bdf8, 0.9, 50); rim.position.set(-14, 8, -10); scene.add(rim);
    const grid = new THREE.GridHelper(32, 24, 0x1e3a5f, 0x111c30); grid.position.y = -4.2; scene.add(grid);

    group = new THREE.Group(); scene.add(group);
    bindControls();
    window.addEventListener('resize', resize);
    loop();
  }

  function resize() {
    if (!ok || !host || !renderer) return;
    const w = host.clientWidth, h = Math.max(host.clientHeight, 1);
    cam.aspect = w / h; cam.updateProjectionMatrix(); renderer.setSize(w, h);
  }

  function bindControls() {
    const dom = renderer.domElement;
    let moved = false, pinch = null;
    dom.style.touchAction = 'none';
    const pos = e => e.touches && e.touches.length ? [e.touches[0].clientX, e.touches[0].clientY] : [e.clientX, e.clientY];
    const gap = e => Math.max(1, Math.hypot(e.touches[0].clientX - e.touches[1].clientX, e.touches[0].clientY - e.touches[1].clientY));
    const start = e => {
      if (e.touches && e.touches.length === 2) { pinch = { d: gap(e), r: sph.r }; moved = true; drag = null; return; }
      const [x, y] = pos(e); drag = { x, y, th: sph.th, ph: sph.ph }; moved = false; goal = null;
    };
    const move = e => {
      if (pinch && e.touches && e.touches.length === 2) { sph.r = Math.max(8, Math.min(48, pinch.r * pinch.d / gap(e))); goal = null; return; }
      if (!drag) return;
      const [x, y] = pos(e), dx = x - drag.x, dy = y - drag.y;
      if (Math.abs(dx) + Math.abs(dy) > 6) moved = true;
      sph.th = drag.th - dx * 0.008;
      sph.ph = Math.max(0.18, Math.min(Math.PI - 0.18, drag.ph - dy * 0.008));
    };
    const end = e => {
      if (e.touches && e.touches.length) return;
      if (drag && !moved) {
        const t = e.changedTouches && e.changedTouches[0];
        pickAt(t ? t.clientX : e.clientX, t ? t.clientY : e.clientY);
      }
      drag = null; pinch = null;
    };
    dom.addEventListener('mousedown', start); window.addEventListener('mousemove', move); window.addEventListener('mouseup', end);
    dom.addEventListener('touchstart', start, { passive: true });
    dom.addEventListener('touchmove', move, { passive: true });
    dom.addEventListener('touchend', end); dom.addEventListener('touchcancel', end);
    dom.addEventListener('wheel', e => {
      e.preventDefault(); goal = null;
      sph.r = Math.max(8, Math.min(48, sph.r + e.deltaY * 0.015));
    }, { passive: false });
  }

  function pickAt(cx, cy) {
    const rect = renderer.domElement.getBoundingClientRect();
    ptr.set(((cx - rect.left) / rect.width) * 2 - 1, -((cy - rect.top) / rect.height) * 2 + 1);
    ray.setFromCamera(ptr, cam);
    const hits = ray.intersectObjects([...nodes3D.values()].map(v => v.mesh));
    onPick(hits.length ? hits[0].object.userData.id : null);
  }

  function makeArrow(a, b, color, hot) {
    const dir = new THREE.Vector3().subVectors(b, a), dist = dir.length();
    if (dist < 2.2) return null;
    const u = dir.clone().normalize();
    const start = a.clone().addScaledVector(u, 1.05), end = b.clone().addScaledVector(u, -1.15);
    const len = start.distanceTo(end), head = Math.min(0.65, len * 0.3), shaft = Math.max(0.1, len - head);
    const g = new THREE.Group(), mat = new THREE.MeshStandardMaterial({
      color, emissive: hot ? color : 0x000000, emissiveIntensity: hot ? 0.8 : 0, roughness: 0.35
    });
    const cyl = new THREE.Mesh(new THREE.CylinderGeometry(hot ? 0.075 : 0.035, hot ? 0.075 : 0.035, shaft, 8), mat);
    cyl.position.y = shaft / 2;
    const cone = new THREE.Mesh(new THREE.ConeGeometry(hot ? 0.22 : 0.14, head, 10), mat);
    cone.position.y = shaft + head / 2;
    g.add(cyl, cone);
    g.position.copy(start);
    g.quaternion.setFromUnitVectors(new THREE.Vector3(0, 1, 0), u);
    return { g, start, end };
  }

  function renderGraph(graph, activePath = [], edgeKind = 'assume', visibleIds = null, extraHot = []) {
    if (!ok) return;
    while (group.children.length) {
      const o = group.children[0]; group.remove(o);
      o.traverse(c => { if (c.geometry) c.geometry.dispose(); if (c.material) c.material.dispose(); });
    }
    labelsEl.textContent = ''; nodes3D.clear(); pulseDots = [];

    const nodes = visibleIds ? graph.nodes.filter(n => visibleIds.has(n.id)) : graph.nodes;
    const tiers = { user: [], role: [], admin: [] };
    nodes.forEach(n => tiers[Engine.isAdmin(n) ? 'admin' : n.type].push(n));
    const layout = [
      [tiers.user, -2.6, Math.max(5.2, tiers.user.length * 1.4)],
      [tiers.role, 0.4, Math.max(4.4, tiers.role.length * 1.5)],
      [tiers.admin, 3.4, Math.max(3.6, tiers.admin.length * 1.55)]
    ];
    const posMap = new Map(), hotSet = new Set([...activePath, ...extraHot]);

    layout.forEach(([arr, y, rad]) => arr.forEach((n, i) => {
      const ang = (i / Math.max(arr.length, 1)) * Math.PI * 2 + (y * 0.35);
      posMap.set(n.id, new THREE.Vector3(Math.cos(ang) * rad, y, Math.sin(ang) * rad));
    }));

    nodes.forEach(n => {
      const p = posMap.get(n.id), isAdm = Engine.isAdmin(n), isHot = hotSet.has(n.id);
      const col = isHot ? C.hot : (isAdm ? C.admin : C[n.type]);
      const geo = n.type === 'user' ? new THREE.SphereGeometry(0.82, 24, 24)
        : (isAdm ? new THREE.OctahedronGeometry(0.98, 0) : new THREE.BoxGeometry(1.3, 1.3, 1.3));
      const mat = new THREE.MeshStandardMaterial({
        color: col, emissive: col, emissiveIntensity: isHot ? 0.65 : (isAdm ? 0.35 : 0.14),
        roughness: 0.28, metalness: 0.35
      });
      const mesh = new THREE.Mesh(geo, mat);
      mesh.position.copy(p); mesh.userData = { id: n.id, isAdm, isHot };
      group.add(mesh);

      if (isAdm || isHot) {
        const ring = new THREE.Mesh(
          new THREE.RingGeometry(1.1, 1.24, 32),
          new THREE.MeshBasicMaterial({ color: isHot ? C.hot : C.admin, side: THREE.DoubleSide, transparent: true, opacity: 0.7 })
        );
        ring.position.copy(p); ring.rotation.x = Math.PI / 2; group.add(ring);
      }

      const tag = document.createElement('div');
      tag.className = 'node-tag' + (isAdm ? ' adm' : '') + (isHot ? ' hot' : '');
      tag.textContent = n.name;
      labelsEl.appendChild(tag);
      nodes3D.set(n.id, { mesh, pos: p, tag });
    });

    const hotEdge = (a, b) => activePath.some((id, i) => id === a && activePath[i + 1] === b);
    const drawn = new Set();
    const addEdge = (a, b, hot, kind) => {
      const key = `${a}>${b}`; if (drawn.has(key) || !posMap.has(a) || !posMap.has(b)) return;
      drawn.add(key);
      const col = hot ? (kind === 'passrole' ? C.pass : C.hot) : C.edge;
      const arr = makeArrow(posMap.get(a), posMap.get(b), col, hot);
      if (!arr) return;
      group.add(arr.g);
      if (hot) {
        const dot = new THREE.Mesh(new THREE.SphereGeometry(0.18, 12, 12), new THREE.MeshBasicMaterial({ color: 0xffffff }));
        group.add(dot);
        pulseDots.push({ dot, start: arr.start, end: arr.end, t: Math.random() });
      }
    };

    graph.edges.forEach(e => addEdge(e.from, e.to, hotEdge(e.from, e.to), e.kind));
    for (let i = 0; i < activePath.length - 1; i++) addEdge(activePath[i], activePath[i + 1], true, edgeKind);

    const pivotSrc = activePath.length >= 2 ? activePath[activePath.length - 2] : activePath[0];
    extraHot.forEach(id => addEdge(pivotSrc, id, true, edgeKind));
    const focus = activePath.filter(id => posMap.has(id));
    if (focus.length) {
      const center = focus.reduce((acc, id) => acc.add(posMap.get(id)), new THREE.Vector3()).divideScalar(focus.length);
      goal = { target: center, r: focus.length > 1 ? 18 : 13 };
    }
  }

  function setView(preset) {
    if (preset === 'reset') goal = { target: new THREE.Vector3(), th: 0.65, ph: 1.05, r: 22 };
    if (preset === 'top') goal = { target: new THREE.Vector3(), th: 0, ph: 0.22, r: 24 };
  }
  function toggleSpin() { autoSpin = !autoSpin; return autoSpin; }
  function toggleLabels() { showLabels = !showLabels; labelsEl.style.display = showLabels ? 'block' : 'none'; return showLabels; }

  function loop() {
    requestAnimationFrame(loop);
    const t = performance.now() * 0.001;
    if (autoSpin && !drag) sph.th += 0.0028;
    if (goal) {
      target.lerp(goal.target, 0.08);
      if (goal.r) sph.r += (goal.r - sph.r) * 0.08;
      if (goal.th !== undefined) sph.th += (goal.th - sph.th) * 0.08;
      if (goal.ph !== undefined) sph.ph += (goal.ph - sph.ph) * 0.08;
      if (target.distanceTo(goal.target) < 0.05 && (!goal.r || Math.abs(sph.r - goal.r) < 0.1)) goal = null;
    }
    cam.position.set(
      target.x + sph.r * Math.sin(sph.ph) * Math.sin(sph.th),
      target.y + sph.r * Math.cos(sph.ph),
      target.z + sph.r * Math.sin(sph.ph) * Math.cos(sph.th)
    );
    cam.lookAt(target);

    nodes3D.forEach(({ mesh }) => {
      if (mesh.userData.isHot || mesh.userData.isAdm) {
        mesh.scale.setScalar(1 + Math.sin(t * 3.5) * (mesh.userData.isHot ? 0.1 : 0.05));
      }
      if (mesh.geometry.type !== 'SphereGeometry') mesh.rotation.y += 0.006;
    });
    pulseDots.forEach(p => { p.t = (p.t + 0.015) % 1; p.dot.position.lerpVectors(p.start, p.end, p.t); });

    renderer.render(scene, cam);
    if (showLabels) {
      const w = host.clientWidth, h = host.clientHeight;
      nodes3D.forEach(({ pos, tag }) => {
        const v = pos.clone().add(new THREE.Vector3(0, 1.25, 0)).project(cam);
        if (v.z > 1) { tag.style.opacity = '0'; return; }
        tag.style.opacity = '1';
        tag.style.transform = `translate(${(v.x * 0.5 + 0.5) * w}px, ${(-v.y * 0.5 + 0.5) * h}px) translate(-50%,-100%)`;
      });
    }
  }

  return { init, renderGraph, setView, toggleSpin, toggleLabels };
})();
