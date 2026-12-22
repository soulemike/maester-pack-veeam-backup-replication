(() => {
  'use strict';
  const $ = id => document.getElementById(id);
  const embedded = $('baseline');
  const fingerprint = embedded.dataset.fingerprint;
  const baseline = JSON.parse(new TextDecoder().decode(Uint8Array.from(atob(embedded.textContent), c => c.charCodeAt(0))));
  const types = ['Backup server', 'Repository', 'Object storage', 'Backup proxy', 'Gateway', 'WAN accelerator', 'Tape / offline copy', 'Recovery compute', 'Recovery orchestrator', 'Monitoring', 'Protected workload', 'Configuration backup', 'Other'];
  const recoveryFlows = ['Replication / recovery', 'Configuration restore', 'Recovery repository access'];
  const flows = ['Protection', 'Infrastructure', 'Backup copy', ...recoveryFlows, 'Management / monitoring', 'Orchestration'];
  const unassigned = 'Unassigned';
  const siteLabel = site => site === unassigned ? 'No planning site assigned' : site;
  const limits = { sites: 12, resources: 60, links: 100, file: 256 * 1024 };
  const empty = () => ({ version: 1, fingerprint, sites: [], resources: [], assignments: [], retired: [], links: [], order: [], notes: '' });
  let draft = empty();
  let resetArmed = false;
  let inspected = '';
  let linkPage = 0;
  let linkScope = '';
  // Maester's opaque sandbox is retained. Only the embedding report can set
  // a theme, and the message contains no inventory or draft data.
  window.addEventListener('message', event => {
    if (event.source !== window.parent || window.parent === window) return;
    const scheme = event.data?.vbrWorkshopTheme;
    if (scheme === 'light' || scheme === 'dark') document.documentElement.style.colorScheme = scheme;
  });
  const original = new Map(baseline.nodes.map(n => [n.id, n]));
  const repositories = baseline.nodes.filter(n => n.observed && ['Repositories', 'Scale-out repositories'].includes(n.kind));
  const jobTargets = baseline.edges.filter(e => ['Configured target', 'Copy target'].includes(e.label) && original.get(e.from)?.kind === 'Jobs');
  const targetIds = new Set(jobTargets.filter(e => e.flow !== 'Backup copy').map(e => e.to));
  const copyTargetIds = new Set(jobTargets.filter(e => e.flow === 'Backup copy').map(e => e.to));
  const exampleSource = repositories.find(n => targetIds.has(n.id) && !copyTargetIds.has(n.id)) || repositories.find(n => !copyTargetIds.has(n.id));
  const mainSite = 'Main site';
  const recoverySite = 'Recovery site';
  const exampleName = 'Example off-site repository';
  const primaryTypes = /^(VSphereBackup|HyperVBackup|CloudDirectorBackup|WindowsAgentBackup\w*|LinuxAgentBackup\w*|FileBackup|ObjectStorageBackup|EntraIDTenantBackup|EntraIDAuditLogBackup|NutanixAHVBackupJob|ProxmoxBackupJob|IrisBackup)$/;
  function suggestSites(example = false) {
    const roles = new Map();
    const assign = (id, site) => {
      if (!original.get(id)?.observed) return;
      if (!roles.has(id)) roles.set(id, new Set());
      roles.get(id).add(site);
    };
    const edges = baseline.edges;
    for (const e of edges) {
      const job = original.get(e.from), repo = original.get(e.to);
      if (job?.kind !== 'Jobs' || !job.observed || !repositories.includes(repo) || !['Configured target', 'Copy target'].includes(e.label)) continue;
      const site = e.flow === 'Backup copy' ? recoverySite : primaryTypes.test(job.resourceType || '') ? mainSite : null;
      if (site) { assign(job.id, site); assign(repo.id, site); }
    }
    if (example && exampleSource) {
      assign(exampleSource.id, mainSite);
      for (const e of edges) if (e.to === exampleSource.id && e.label === 'Configured target' && e.flow !== 'Backup copy') assign(e.from, mainSite);
    }
    const inherit = (kind, labels) => {
      for (const node of baseline.nodes.filter(n => n.observed && n.kind === kind)) {
        const refs = edges.filter(e => e.to === node.id && labels.includes(e.label));
        if (!refs.length || refs.some(e => !roles.has(e.from))) continue;
        const sites = new Set(refs.flatMap(e => [...roles.get(e.from)]));
        // Keep shared infrastructure out of either site, including hosts of
        // proxies that serve more than one site.
        for (const site of sites) assign(node.id, site);
      }
    };
    inherit('Backup proxies', ['Configured backup proxy', 'Configured off-host proxy']);
    inherit('Managed servers', ['Hosted by', 'Runs on']);
    return [...roles].filter(([, sites]) => sites.size === 1).map(([id, sites]) => [id, [...sites][0]]);
  }
  const suggestedSites = suggestSites();
  const draftIsEmpty = () => saveable() === JSON.stringify(empty(), null, 2);
  function addSiteAssignments(assignments) {
    const byId = new Map(draft.assignments);
    const needed = [...new Set(assignments.map(([, site]) => site))].filter(site => !draft.sites.includes(site));
    if (needed.some(site => draft.sites.some(s => s.toLowerCase() === site.toLowerCase())) || draft.sites.length + needed.length > limits.sites) return false;
    draft.sites.push(...needed);
    for (const [id, site] of assignments) if (!byId.has(id)) byId.set(id, site);
    draft.assignments = [...byId];
    return true;
  }
  const status = message => { $('status').textContent = message; };
  const nameOk = (v, max) => typeof v === 'string' && v === v.trim() && v.length > 0 && v.length <= max && !/[\p{Cc}\p{Cf}]/u.test(v);
  const row = (list, max) => Array.isArray(list) && list.length <= max;
  const unique = values => new Set(values).size === values.length;
  const edgeKey = e => JSON.stringify([e.from, e.to, e.flow]);
  const saveable = () => JSON.stringify(draft, null, 2);

  function validate(p) {
    if (!p || p.version !== 1 || p.fingerprint !== fingerprint || !row(p.sites, limits.sites) || !row(p.resources, limits.resources) ||
        !row(p.assignments, original.size) || !row(p.retired, original.size) || !row(p.links, limits.links) || typeof p.notes !== 'string' || p.notes.length > 2000) return null;
    if (!p.sites.every(s => nameOk(s, 64) && s.toLowerCase() !== unassigned.toLowerCase()) || !unique(p.sites.map(s => s.toLowerCase()))) return null;
    const validSite = s => s === unassigned || p.sites.includes(s);
    if (!p.resources.every(n => n && typeof n.id === 'string' && /^p[1-9]\d{0,5}$/.test(n.id) && nameOk(n.name, 96) && types.includes(n.kind) && validSite(n.site)) || !unique(p.resources.map(n => n.id))) return null;
    if (!p.assignments.every(a => Array.isArray(a) && a.length === 2 && original.has(a[0]) && validSite(a[1])) || !unique(p.assignments.map(a => a[0]))) return null;
    if (!p.retired.every(id => original.get(id)?.observed) || !unique(p.retired)) return null;
    const ids = new Set([...original.keys(), ...p.resources.map(n => n.id)]);
    if (!p.links.every(e => e && ids.has(e.from) && ids.has(e.to) && e.from !== e.to && flows.includes(e.flow)) || !unique(p.links.map(edgeKey))) return null;
    const order = p.order ?? [];
    if (!row(order, ids.size) || !order.every(id => ids.has(id)) || !unique(order)) return null;
    return { ...empty(), sites: [...p.sites], resources: p.resources.map(({id, name, kind, site}) => ({id, name, kind, site})), assignments: p.assignments.map(a => [...a]), retired: [...p.retired], links: p.links.map(({from, to, flow}) => ({from, to, flow})), order: [...order], notes: p.notes };
  }

  function options(id, entries, preferred) {
    const control = $(id);
    const previous = preferred ?? control.value;
    control.replaceChildren(...entries.map(([value, label]) => new Option(label, value)));
    if (entries.some(([v]) => v === previous)) control.value = previous;
  }
  function nodesFor(proposed) {
    const sites = new Map(proposed ? draft.assignments : []);
    const nodes = [...baseline.nodes.map(n => ({...n, site: sites.get(n.id) || unassigned, retired: proposed && draft.retired.includes(n.id)})),
      ...(proposed ? draft.resources.map(n => ({...n, planned: true})) : [])];
    const rank = new Map((proposed ? draft.order : []).map((id, i) => [id, i]));
    return nodes.sort((a, b) => (rank.get(a.id) ?? nodes.length) - (rank.get(b.id) ?? nodes.length));
  }
  const label = n => `${n.name} · ${n.kind}${n.planned ? ' · Proposed' : n.observed ? '' : ' · Referenced only'}${n.retired ? ' · Retire' : ''}`;
  function svgNode(tag, attrs, content) {
    const el = document.createElementNS('http://www.w3.org/2000/svg', tag);
    for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, v);
    if (content) el.textContent = content;
    return el;
  }
  function resourceIcon(kind, x, y) {
    const category = /repository|repositories|storage|tape/i.test(kind) ? 'storage' :
      /server|proxy|proxies|compute|computer/i.test(kind) ? 'host' : /job|backup$/i.test(kind) ? 'job' :
      /gateway|WAN|Entra|monitor/i.test(kind) ? 'network' : 'other';
    const symbols = {
      storage: 'M3 5c0-3 14-3 14 0v10c0 3-14 3-14 0V5zm0 0c0 3 14 3 14 0M3 10c0 3 14 3 14 0',
      host: 'M3 3h14v6H3zM3 11h14v6H3zM6 6h1m-1 8h1',
      job: 'M5 2h7l4 4v12H5zM8 9h5m-5 4h5',
      network: 'M3 10h14M10 3v14M3 10l2-2m-2 2 2 2m12-2-2-2m2 2-2 2M10 3l-2 2m2-2 2 2m-2 12-2-2m2 2 2-2',
      other: 'M10 2 18 6v8l-8 4-8-4V6zM2 6l8 4 8-4m-8 4v8'
    };
    return svgNode('path', { d: symbols[category], transform: `translate(${x} ${y})`, class: `resource-icon icon-${category}`, 'aria-hidden': 'true' });
  }
  function inspect(id) {
    inspected = id;
    if (id && $('view').value === 'proposed') {
      $('assign-resource').value = id;
      const resource = nodesFor(true).find(n => n.id === id);
      if (resource) $('assign-site').value = resource.site;
      updateActionButtons();
    }
    renderView();
  }
  function arrange(id, target) {
    const nodes = nodesFor(true);
    if (id === target || nodes.find(n => n.id === id)?.site !== nodes.find(n => n.id === target)?.site) return false;
    const order = nodes.map(n => n.id);
    const destination = order.indexOf(target);
    if (destination < 0) return false;
    order.splice(order.indexOf(id), 1);
    order.splice(destination, 0, id);
    draft.order = order;
    status('Arrangement updated. Save to keep this draft.');
    return true;
  }
  const flowClass = { 'Backup copy': 'copy', ...Object.fromEntries(recoveryFlows.map(flow => [flow, 'recovery'])), 'Management / monitoring': 'management', 'Orchestration': 'orchestration' };
  function zoomDiagram() {
    const svg = $('diagram').querySelector('svg');
    if (svg) svg.style.width = $('zoom').value === 'Fit width' ? '' : `${880 * Number.parseInt($('zoom').value, 10) / 100}px`;
  }
  function draw(nodes, focused, proposed) {
    const groups = new Map();
    for (const n of nodes) {
      if (!groups.has(n.site)) groups.set(n.site, []);
      groups.get(n.site).push(n);
    }
    const svg = svgNode('svg', { role: 'group', 'aria-label': 'Site and resource relationships; named connections follow the diagram' });
    const groupsLayer = svgNode('g', {}), nodesLayer = svgNode('g', {});
    svg.append(groupsLayer, nodesLayer);
    let y = 8;
    const siteGroups = [...groups].sort(([a], [b]) => Number(a === unassigned) - Number(b === unassigned));
    for (const [site, resources] of siteGroups) {
      const height = 66 + Math.ceil(resources.length / 4) * 100;
      groupsLayer.append(svgNode('rect', { x: 8, y, width: 864, height, rx: 10, class: `site${site === unassigned ? ' site-unassigned' : ''}` }),
        svgNode('text', { x: 20, y: y + 24, class: 'site-label' }, `${siteLabel(site)} · ${resources.length}`),
        svgNode('text', { x: 20, y: y + 42, class: 'site-caption' }, site === unassigned ? (proposed ? 'Select a card to assign it in the inspector.' : 'Site assignments are not part of the observed snapshot.') : site === mainSite ? 'Production and first backup' : site === recoverySite ? 'Off-site backup and recovery' : 'Planning site'));
      resources.forEach((n, i) => {
        const x = 20 + (i % 4) * 213, top = y + 54 + Math.floor(i / 4) * 100;
        const g = svgNode('g', { class: `resource${n.retired ? ' retired' : ''}`, 'data-resource': n.id, tabindex: 0, role: 'button', 'aria-label': label(n), 'aria-pressed': inspected === n.id });
        g.append(svgNode('title', {}, label(n)), svgNode('rect', { x, y: top, width: 198, height: 84, rx: 6, class: `${n.planned ? 'planned' : n.observed ? '' : 'reference-card'} ${focused === n.id || inspected === n.id ? 'focused' : ''}` }), resourceIcon(n.kind, x + 8, top + 8));
        const block = svgNode('foreignObject', { x: x + 34, y: top + 7, width: 155, height: 72, 'pointer-events': 'none' });
        const name = document.createElement('div'), type = document.createElement('div');
        name.className = 'card-name'; name.textContent = n.name;
        type.className = 'card-kind'; type.textContent = n.retired ? 'Proposed retirement' : n.planned ? `Proposed · ${n.kind}` : n.observed ? n.kind : 'Referenced only';
        block.append(name, type); g.append(block);
        const refocus = () => $('diagram').querySelector(`[data-resource="${n.id}"]`)?.focus({ preventScroll: true });
        let drag = null;
        g.addEventListener('pointerdown', event => {
          if (proposed && event.isPrimary && event.button === 0) { drag = [event.clientX, event.clientY]; g.setPointerCapture(event.pointerId); }
        });
        g.addEventListener('pointerup', event => {
          if (!drag) return;
          const moved = Math.hypot(event.clientX - drag[0], event.clientY - drag[1]) > 8;
          drag = null;
          if (!moved) return;
          const target = document.elementFromPoint(event.clientX, event.clientY)?.closest('[data-resource]')?.dataset.resource;
          if (target && arrange(n.id, target)) { inspect(n.id); refocus(); }
        });
        g.addEventListener('pointercancel', () => { drag = null; });
        g.addEventListener('click', () => { inspect(n.id); refocus(); });
        g.addEventListener('keydown', event => {
          if (event.key === 'Enter' || event.key === ' ') { event.preventDefault(); inspect(n.id); refocus(); }
          const offset = { ArrowLeft: -1, ArrowRight: 1, ArrowUp: -4, ArrowDown: 4 }[event.key];
          if (proposed && offset && resources[i + offset]) {
            event.preventDefault();
            if (arrange(n.id, resources[i + offset].id)) { inspect(n.id); refocus(); }
          }
        });
        nodesLayer.append(g);
      });
      y += height + 12;
    }
    svg.setAttribute('viewBox', `0 0 880 ${y}`);
    $('diagram').replaceChildren(nodes.length ? svg : document.createTextNode('No resources are visible for this view.'));
    zoomDiagram();
  }

  function renderLinks(links, lookup, scope) {
    if (scope !== linkScope) { linkScope = scope; linkPage = 0; }
    const pairs = new Map();
    for (const e of links) {
      const key = `${e.from}|${e.to}`;
      if (!pairs.has(key)) pairs.set(key, { from: lookup.get(e.from), to: lookup.get(e.to), edges: [] });
      pairs.get(key).edges.push(e);
    }
    const lanes = [...pairs.values()].sort((a, b) => Number(b.edges.some(e => e.planned)) - Number(a.edges.some(e => e.planned))), pageSize = 8;
    linkPage = Math.max(0, Math.min(linkPage, Math.ceil(lanes.length / pageSize) - 1));
    const start = linkPage * pageSize;
    $('links-prev').disabled = linkPage === 0;
    $('links-next').disabled = start + pageSize >= lanes.length;
    $('links-range').textContent = lanes.length ? `${start + 1}–${Math.min(start + pageSize, lanes.length)} of ${lanes.length} directed pairs` : 'No connections match this view.';
    const endpoint = (resource, direction) => {
      const button = document.createElement('button'), detail = document.createElement('small');
      button.type = 'button'; button.className = 'lane-endpoint'; button.textContent = resource.name;
      button.setAttribute('aria-label', `${direction}: ${label(resource)}`);
      detail.textContent = `${direction} · ${resource.kind}${resource.planned ? ' · Proposed' : resource.observed ? '' : ' · Referenced only'}`;
      button.append(detail); button.onclick = () => { $('focus').value = resource.id; inspect(resource.id); $('focus').focus(); };
      return button;
    };
    $('visible-links').replaceChildren(...lanes.slice(start, start + pageSize).map(({from, to, edges}) => {
      const lane = document.createElement('li'), middle = document.createElement('div'), arrow = document.createElement('span');
      lane.className = 'connection-lane'; middle.className = 'lane-flow';
      arrow.className = 'lane-arrow'; arrow.setAttribute('aria-hidden', 'true'); arrow.textContent = '⟶';
      const uniqueLabels = new Map(edges.map(e => [`${e.label || e.flow}|${Boolean(e.planned)}`, e]));
      middle.append(...[...uniqueLabels.values()].map(e => {
        const name = document.createElement('small');
        name.className = `${e.planned ? 'planned-flow' : ''} ${flowClass[e.flow] || ''}`;
        name.textContent = `${e.label || e.flow}${e.planned ? ' · Proposed' : ''}`;
        return name;
      }), arrow);
      lane.append(endpoint(from, 'From'), middle, endpoint(to, 'To'));
      return lane;
    }));
  }

  function renderView() {
    const proposed = $('view').value === 'proposed';
    $('edit').disabled = !proposed;
    $('site-actions').querySelectorAll('input, button').forEach(control => { control.disabled = !proposed; });
    const nodes = nodesFor(proposed), lookup = new Map(nodes.map(n => [n.id, n]));
    options('focus', [['', 'All resources'], ...nodes.map(n => [n.id, label(n)])]);
    const selected = $('focus').value, flow = $('filter').value;
    let links = [...baseline.edges, ...(proposed ? draft.links.map(e => ({...e, planned: true})) : [])];
    links = links.filter(e => (!flow || (flow === 'recovery' ? recoveryFlows.includes(e.flow) : e.flow === flow)) && (!selected || e.from === selected || e.to === selected));
    const ids = new Set(links.flatMap(e => [e.from, e.to]));
    if (selected) ids.add(selected);
    draw(selected || flow ? nodes.filter(n => ids.has(n.id)) : nodes, selected, proposed);
    const resource = lookup.get(inspected);
    $('inspect-name').textContent = resource?.name || 'Select a resource on the diagram.';
    $('focus-selected').disabled = !resource;
    $('link-from').disabled = $('link-to').disabled = !resource || !proposed;
    $('inspect-assignment').hidden = !proposed || !resource;
    if (proposed && resource) {
      options('inspect-site', [[unassigned, siteLabel(unassigned)], ...draft.sites.map(s => [s, s])], resource.site);
      $('inspect-site').disabled = $('inspect-assign').disabled = !draft.sites.length;
      $('inspect-site-hint').textContent = draft.sites.length ? 'This changes only the proposed design.' : 'Add a site above the diagram first. Your selected resource will stay selected.';
    }
    const fields = resource ? [['Component', resource.kind], ['Planning site', siteLabel(resource.site)], ['Status', resource.retired ? 'Proposed retirement' : resource.planned ? 'Proposed resource' : resource.observed ? 'Observed resource' : 'Referenced only'], ['Inventory ID', resource.sourceId || '—'], ['Visible relationships', String(links.filter(e => e.from === resource.id || e.to === resource.id).length)]] : [];
    $('inspect-fields').replaceChildren(...fields.flatMap(([name, value]) => ['dt','dd'].map((tag, i) => {
      const el = document.createElement(tag); el.textContent = i ? value : name; return el;
    })));
    if (resource) {
      const facts = baseline.edges.filter(e => e.from === resource.id && (e.label === 'Hosted by' || e.label === 'Runs on' || e.label.startsWith('Configured') && e.label.includes('proxy')));
      const lines = facts.flatMap(e => {
        const target = original.get(e.to);
        if (e.label.includes('proxy')) {
          const hosts = baseline.edges.filter(h => h.from === e.to && h.label === 'Runs on').map(h => original.get(h.to).name);
          return [`${e.label}: ${target.name}${hosts.length ? ` · proxy host: ${hosts.join(', ')}` : ''}`];
        }
        const role = target.isBackupServer === true ? ' · VBR backup server' : target.isBackupServer === false ? ' · separate managed host' : '';
        return [`${e.label}: ${target.name}${role}`];
      });
      if (!lines.length && resource.observed && resource.kind === 'Jobs') lines.push('No explicit proxy or execution host was reported in the collected job record.');
      if (!lines.length && repositories.includes(original.get(resource.id))) lines.push('No hosting relationship was reported. A repository type does not establish its physical host or site.');
      for (const [key, value] of [['VBR resource type', resource.resourceType], ...lines.map(line => ['Infrastructure', line])]) {
        if (!value) continue;
        const dt = document.createElement('dt'), dd = document.createElement('dd'); dt.textContent = key; dd.textContent = value; $('inspect-fields').append(dt, dd);
      }
    }
    $('presets').querySelectorAll('button').forEach(b => b.setAttribute('aria-pressed', String(b.value === flow)));
    renderLinks(links, lookup, JSON.stringify([proposed, selected, flow]));
    renderReview(proposed);
  }

  function renderReview(proposed) {
    const plan = nodesFor(true), lookup = new Map(plan.map(n => [n.id, n]));
    const assignments = draft.assignments.filter(([, site]) => site !== unassigned);
    const changes = [
      ...draft.sites.map(site => `Site added: ${site}`),
      ...assignments.map(([id, site]) => `Site assignment: ${lookup.get(id).name} — ${siteLabel(unassigned)} → ${site}`),
      ...draft.resources.map(n => `Resource added: ${n.name} (${n.kind}) · ${siteLabel(n.site)}`),
      ...draft.retired.map(id => `Planned retirement: ${lookup.get(id).name}`),
      ...draft.links.map(e => `Connection added: ${lookup.get(e.from).name} → ${lookup.get(e.to).name} (${e.flow})`)
    ];
    $('review-summary').textContent = changes.length ? `${changes.length} proposed ${changes.length === 1 ? 'change' : 'changes'} · Viewing ${proposed ? 'proposed design' : 'observed baseline'}.` : 'No site or resource changes yet. The proposed design matches the observed baseline.';
    $('diagram-title').textContent = proposed ? 'Proposed design' : 'Observed baseline';
    $('diagram-state').textContent = proposed ? (changes.length ? `${draft.resources.length} added resources · ${assignments.length} site assignments · ${draft.links.length} proposed connections · ${draft.retired.length} planned retirements` : 'Draft has no changes yet. Try the example or edit the draft to see a difference.') : 'Read-only VBR snapshot. No planning sites, proposed resources, or draft connections are shown here.';
    const hasDraft = !draftIsEmpty();
    $('load-example').disabled = hasDraft;
    $('apply-sites').disabled = !suggestedSites.some(([id]) => !draft.assignments.some(([assigned]) => assigned === id));
    $('example-status').textContent = hasDraft ? 'A draft already exists. Save it before resetting if you want to try the example.' : '';
    $('review-next').textContent = !draft.sites.length ? 'Suggested first step: add a site you know, then assign a resource to see the difference.' :
      plan.some(n => n.observed && n.site === unassigned) ? 'Suggested next step: assign resources whose sites you know. Leave the rest unassigned rather than guessing.' :
      'Suggested next step: compare both views, review any new dependencies with the team, then save the plan.';
    $('review-list').replaceChildren(...changes.map(change => { const li = document.createElement('li'); li.textContent = change; return li; }));
    document.querySelectorAll('[data-view]').forEach(button => button.setAttribute('aria-pressed', String(button.dataset.view === $('view').value)));
  }

  function updateActionButtons() {
    const id = $('assign-resource').value;
    $('retire').disabled = !original.get(id)?.observed;
    $('retire').textContent = draft.retired.includes(id) ? 'Undo retirement' : 'Mark for retirement';
    $('remove-resource').disabled = !draft.resources.some(n => n.id === id);
  }
  function render() {
    const nodes = nodesFor(true), lookup = new Map(nodes.map(n => [n.id, n]));
    const resourceOptions = nodes.map(n => [n.id, label(n)]);
    const siteOptions = [unassigned, ...draft.sites].map(s => [s, siteLabel(s)]);
    for (const id of ['assign-resource', 'from', 'to']) options(id, [['', 'Choose a resource'], ...resourceOptions]);
    for (const id of ['resource-site', 'assign-site']) options(id, siteOptions);
    $('notes').value = draft.notes;
    $('proposed-links').replaceChildren(...draft.links.map((e, i) => {
      const li = document.createElement('li'), button = document.createElement('button');
      li.textContent = `${lookup.get(e.from).name} → ${lookup.get(e.to).name}: ${e.flow} `;
      button.type = 'button'; button.textContent = 'Remove';
      button.onclick = () => { draft.links.splice(i, 1); edited('Connection removed.'); };
      li.append(button); return li;
    }));
    updateActionButtons(); renderView();
  }
  function edited(message) { resetArmed = false; $('reset').textContent = 'Reset draft'; status(`${message} Save to keep this draft.`); render(); }
  function onSubmit(id, fn) {
    // The Maester attachment sandbox does not allow native form submission.
    const form = $(id);
    form.querySelector('button').addEventListener('click', fn);
    form.addEventListener('keydown', e => {
      if (e.key === 'Enter' && !e.isComposing && e.target instanceof HTMLInputElement) { e.preventDefault(); fn(); }
    });
  }
  options('resource-type', types.map(x => [x, x]));
  options('filter', [['', 'All relationships'], ['recovery', 'All recovery flows'], ...flows.map(x => [x, x])]);
  options('flow', flows.map(x => [x, x]));
  for (const [value, text] of [['', 'All flows'], ['Protection', 'Protection'], ['Backup copy', 'Off-site copies'], ['recovery', 'Recovery'], ['Management / monitoring', 'Management']]) {
    const button = document.createElement('button'); button.type = 'button'; button.value = value; button.textContent = text;
    button.onclick = () => { $('filter').value = value; renderView(); }; $('presets').append(button);
  }
  for (const id of ['view', 'filter']) $(id).addEventListener('change', renderView);
  document.querySelectorAll('[data-view]').forEach(button => {
    button.onclick = () => { $('view').value = button.dataset.view; renderView(); };
  });
  $('focus').addEventListener('change', () => inspect($('focus').value));
  $('zoom').addEventListener('change', zoomDiagram);
  $('links-prev').onclick = () => { linkPage--; renderView(); };
  $('links-next').onclick = () => { linkPage++; renderView(); };
  $('fit').onclick = () => {
    if ($('view').value === 'proposed') { draft.order = []; status('Arrangement reset. Save to keep this draft.'); }
    $('zoom').value = 'Fit width'; renderView();
  };
  $('clear-focus').onclick = () => { $('focus').value = ''; inspect(''); };
  $('focus-selected').onclick = () => { $('focus').value = inspected; renderView(); };
  $('link-from').onclick = () => { $('from').value = inspected; $('to').focus(); };
  $('link-to').onclick = () => { $('to').value = inspected; $('flow').focus(); };
  $('assign-resource').addEventListener('change', updateActionButtons);
  $('notes').addEventListener('input', () => { draft.notes = $('notes').value; resetArmed = false; $('reset').textContent = 'Reset draft'; status('Notes edited. Save to keep this draft.'); renderReview($('view').value === 'proposed'); });
  $('site-suggestions').textContent = suggestedSites.length ? `${suggestedSites.length} observed resources have suggested placements based on primary or copy job targets and explicit infrastructure references. Shared resources and unknowns stay unassigned.` : 'No site assignments can be suggested from the collected job types and targets. Assign sites manually or try the example.';
  $('apply-sites').onclick = () => {
    if (!suggestedSites.length) return;
    if (!addSiteAssignments(suggestedSites)) return status('Cannot add the suggested site names. Check your draft site names and limit.');
    $('view').value = 'proposed'; $('filter').value = ''; $('focus').value = '';
    edited('Suggested site assignments added. Verify the physical locations before adopting them.');
  };
  if (exampleSource) {
    $('example-option').hidden = false;
    $('example-description').textContent = `Keep the first backup on ${exampleSource.name} at Main site. At Recovery site, model an off-site repository, an independently accessible encrypted VBR configuration backup, and a standby VBR server activated during disaster recovery. This is not clustered HA.`;
    $('load-example').onclick = () => {
      if (!draftIsEmpty()) return;
      const exampleAssignments = new Map(suggestSites(true));
      // In the illustration the chosen source is explicitly assumed to be Main.
      exampleAssignments.set(exampleSource.id, mainSite);
      addSiteAssignments([...exampleAssignments]);
      if (!draft.sites.includes(recoverySite)) draft.sites.push(recoverySite);
      draft.resources.push(
        {id: 'p1', name: exampleName, kind: 'Repository', site: recoverySite},
        {id: 'p2', name: 'Encrypted VBR configuration backup', kind: 'Configuration backup', site: recoverySite},
        {id: 'p3', name: 'Standby VBR — configuration restore', kind: 'Backup server', site: recoverySite}
      );
      draft.links.push(
        {from: exampleSource.id, to: 'p1', flow: 'Backup copy'},
        {from: 'p2', to: 'p3', flow: 'Configuration restore'},
        {from: 'p3', to: 'p1', flow: 'Recovery repository access'}
      );
      draft.notes = 'Illustrative backup-copy DR, not HA. Keep the encrypted VBR configuration backup and its passphrase accessible independently of Main site. The configuration backup carries job definitions and settings, not workload data. Activate the compatible standalone VBR server only during recovery or an isolated test. Verify repository access, rescan or import backups as needed, and validate job mappings before enabling schedules. Do not run the same jobs from both servers.';
      $('view').value = 'proposed'; $('filter').value = ''; $('focus').value = ''; inspected = 'p3'; linkPage = 0;
      edited('Example proposal loaded. Compare both views or continue editing.');
    };
  }
  onSubmit('site-form', () => {
    const name = $('site-name').value.trim();
    if (!nameOk(name, 64) || [unassigned, ...draft.sites].some(s => s.toLowerCase() === name.toLowerCase()) || draft.sites.length >= limits.sites) return status('Choose a unique site name; up to 12 sites are supported.');
    draft.sites.push(name); $('site-name').value = ''; edited('Site added.'); $('resource-site').value = name;
    if (inspected) { $('inspect-site').value = name; $('inspect-site').focus(); }
  });
  onSubmit('resource-form', () => {
    const name = $('resource-name').value.trim();
    if (!nameOk(name, 96) || draft.resources.length >= limits.resources) return status('Enter a resource name; up to 60 proposals are supported.');
    let n = 1; const used = new Set(draft.resources.map(x => x.id));
    while (used.has(`p${n}`)) n++;
    draft.resources.push({ id: `p${n}`, name, kind: $('resource-type').value, site: $('resource-site').value });
    $('resource-name').value = ''; edited('Proposed resource added.');
  });
  function assignSite(id, site) {
    const proposed = draft.resources.find(n => n.id === id);
    if (proposed) proposed.site = site;
    else if (original.has(id)) draft.assignments = [...draft.assignments.filter(a => a[0] !== id), [id, site]];
    else return;
    edited('Draft site assignment updated.');
  }
  onSubmit('assign-form', () => assignSite($('assign-resource').value, $('assign-site').value));
  $('inspect-assign').onclick = () => assignSite(inspected, $('inspect-site').value);
  $('retire').onclick = () => {
    const id = $('assign-resource').value;
    if (!original.get(id)?.observed) return;
    draft.retired = draft.retired.includes(id) ? draft.retired.filter(x => x !== id) : [...draft.retired, id];
    edited('Draft retirement updated.');
  };
  $('remove-resource').onclick = () => {
    const id = $('assign-resource').value;
    if (!draft.resources.some(n => n.id === id)) return;
    draft.resources = draft.resources.filter(n => n.id !== id);
    draft.links = draft.links.filter(e => e.from !== id && e.to !== id);
    draft.order = draft.order.filter(x => x !== id);
    edited('Proposal and its draft connections removed.');
  };
  onSubmit('link-form', () => {
    const e = { from: $('from').value, to: $('to').value, flow: $('flow').value };
    if (!e.from || !e.to || e.from === e.to || draft.links.some(x => edgeKey(x) === edgeKey(e)) || draft.links.length >= limits.links) return status('Use different resources and a unique flow; up to 100 proposed connections are supported.');
    draft.links.push(e); edited('Proposed connection added.');
  });
  $('reset').onclick = () => {
    if (!resetArmed) { resetArmed = true; $('reset').textContent = 'Confirm reset'; return status('Click Confirm reset to discard unsaved draft changes.'); }
    draft = empty(); inspected = ''; edited('Draft reset to the observed snapshot.');
  };
  $('save').onclick = () => {
    const url = URL.createObjectURL(new Blob([saveable()], { type: 'application/json' }));
    const anchor = document.createElement('a'); anchor.href = url; anchor.download = 'vbr-architecture-plan.json'; anchor.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    status('Private plan download requested. Open it only with this report snapshot.');
  };
  $('open').onchange = async () => {
    const file = $('open').files[0]; $('open').value = '';
    if (!file) return;
    try {
      if (file.size > limits.file) throw new Error('size');
      const candidate = validate(JSON.parse(await file.text()));
      if (!candidate) throw new Error('schema');
      draft = candidate; $('view').value = 'proposed'; resetArmed = false; $('reset').textContent = 'Reset draft'; render();
      status('Private draft opened. This report’s observed snapshot is unchanged.');
    } catch { status('Plan could not be opened. Use a valid plan from this exact report snapshot (maximum 256 KiB). Current draft kept.'); }
  };
  $('baseline-info').textContent = `Snapshot: ${baseline.endpoint || 'VBR'} · ${baseline.collectedAt} · ${baseline.nodes.filter(n => n.observed).length} observed resources · ${baseline.edges.length} API references. ${baseline.truncated ? 'Some workshop resources or links were omitted (inventory scope or workshop limits). ' : ''}See Environment Summary for source visibility.`;
  render();
})();
