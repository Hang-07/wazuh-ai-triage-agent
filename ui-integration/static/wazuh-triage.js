const api='/api/v1';
const rules=document.querySelector('#rules'); const form=document.querySelector('#form');
async function load() {
  const subscriptions = await request('/subscriptions');
  rules.replaceChildren();
  if (!subscriptions.length) row(rules, ['No registered rules.']);
  for (const rule of subscriptions) {
    const path = '/subscriptions/' + rule.wazuh_rule_id;
    const toggle = document.createElement('label');
    toggle.className = 'switch';
    const check = document.createElement('input');
    check.type = 'checkbox';
    check.checked = rule.enabled;
    check.setAttribute('aria-label', 'Enable AI for rule ' + rule.wazuh_rule_id);
    check.onchange = async () => {
      check.disabled = true;
      try { await request(path, 'PATCH', {enabled: check.checked}); }
      catch (error) { check.checked = !check.checked; report(error); }
      finally { check.disabled = false; }
    };
    const slider = document.createElement('span');
    slider.className = 'slider';
    toggle.append(check, slider);
    row(rules, [toggle, rule.wazuh_rule_id, rule.rule_name,
      button('Delete', async () => {
        if (!confirm('Remove rule ' + rule.wazuh_rule_id + ' from AI triage? Existing jobs are kept.')) return;
        await request(path, 'DELETE');
        await load();
      })]);
  }
}
document.querySelector('#show-form').onclick=()=>form.classList.remove('hidden');document.querySelector('#cancel').onclick=()=>form.classList.add('hidden');
document.querySelector('#save').onclick=async()=>{const body={wazuh_rule_id:document.querySelector('#rule-id').value,rule_name:document.querySelector('#rule-name').value,enabled:true};const r=await fetch(`${api}/subscriptions`,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});if(!r.ok){alert((await r.json()).detail||'Could not add rule');return;}form.classList.add('hidden');load();};load().catch(report);

const select = id => document.getElementById(id);
const editor = select('document-form');
let kind = 'skills';
let editing = null;
let documentContent = '';

async function request(path, method = 'GET', body) {
  const response = await fetch(api + path, {
    method, headers: {'Content-Type': 'application/json'}, body: JSON.stringify(body)
  });
  const data = await response.json();
  if (!response.ok) throw Error(typeof data.detail === 'string' ? data.detail : JSON.stringify(data.detail));
  return data;
}

function button(label, action) {
  const element = document.createElement('button');
  element.textContent = label;
  element.className = 'secondary';
  element.onclick = () => action().catch(report);
  return element;
}
function report(error) { select('notice').textContent = error.message; }
function row(body, cells) {
  const tr = body.insertRow();
  for (const value of cells) {
    const cell = tr.insertCell();
    if (value instanceof Node) cell.append(value);
    else cell.textContent = value;
  }
}
function openEditor(item) {
  editing = item;
  documentContent = item?.content || '';
  editor.reset();
  select('doc-name').value = item?.name || '';
  select('doc-description').value = item?.description || '';
  select('file-label').textContent = kind === 'skills' ? 'Skill file (.md)' : 'Baseline file (.yaml)';
  select('file-name').textContent = item ? 'Current file saved' : 'No file selected';
  select('doc-file').accept = kind === 'skills' ? '.md' : '.yaml,.yml';
  editor.hidden = false;
}
select('doc-file').onchange = async event => {
  const file = event.target.files[0];
  if (!file) return;
  const valid = kind === 'skills' ? /\.md$/i : /\.ya?ml$/i;
  if (!valid.test(file.name) || file.size > 32000) return report(Error('Choose a supported file up to 32 KB.'));
  documentContent = await file.text();
  select('file-name').textContent = file.name;
  if (!select('doc-name').value) select('doc-name').value = file.name;
};
select('new-document').onclick = () => openEditor(null);
select('cancel-document').onclick = () => { editor.hidden = true; };
editor.onsubmit = async event => {
  event.preventDefault();
  try {
    if (!documentContent) throw Error('Choose a file before saving.');
    await request('/knowledge/' + kind + (editing ? '/' + editing.id : ''), editing ? 'PUT' : 'POST', {
      name: select('doc-name').value, description: select('doc-description').value,
      content: documentContent, enabled: editing ? Boolean(editing.enabled) : true
    });
    editor.hidden = true;
    await documentsList();
  } catch (error) { report(error); }
};
async function documentsList() {
  const selected = kind;
  const docs = await request('/knowledge/' + selected);
  if (selected !== kind) return;
  const body = select('documents');
  body.replaceChildren();
  if (!docs.length) row(body, ['No ' + selected + ' added yet.']);
  for (const item of docs) {
    const path = '/knowledge/' + selected + '/' + item.id;
    const actions = document.createElement('div');
    actions.append(button('Edit', async () => openEditor(item)), button('Delete', async () => {
      if (confirm('Delete ' + item.name + '?')) { await request(path, 'DELETE'); await documentsList(); }
    }));
    row(body, [item.name, item.description, button(item.enabled ? 'Enabled' : 'Disabled', async () => {
      await request(path, 'PUT', {...item, enabled: !item.enabled}); await documentsList();
    }), actions]);
  }
}
async function jobsList() {
  const jobs = await request('/jobs');
  const body = select('jobs-body');
  body.replaceChildren();
  if (!jobs.length) row(body, ['No triage jobs yet.']);
  for (const job of jobs) {
    const actions = document.createElement('div');
    actions.className = 'job-actions';
    actions.append(button('View', async () => {
      const detail = select('result');
      if (!detail.hidden && detail.dataset.job === job.id) {
        detail.hidden = true;
        return;
      }
      showResult(await request('/jobs/' + job.id));
    }));
    if (['Completed', 'Failed'].includes(job.status)) {
      actions.append(button('Remove', async () => {
        if (!confirm('Remove this finished job from the list? Its evidence and triage history are kept.')) return;
        await request('/jobs/' + job.id, 'DELETE');
        if (select('result').dataset.job === job.id) select('result').hidden = true;
        await jobsList();
      }));
    }
    row(body, [job.alert_id, job.trigger_rule_id, job.status, job.result?.suggested_disposition || '—', actions]);
  }
}
function sourceValue(source, path) {
  return path.split('.').reduce((value, key) => value?.[key], source);
}
function fieldRows(source, alertId) {
  const rows = [['id', alertId]];
  for (const path of [
    'timestamp', 'agent.name', 'agent.ip', 'rule.id', 'rule.description',
    'data.win.system.eventID', 'data.win.eventdata.scriptBlockText',
    'syscheck.event', 'syscheck.path', 'syscheck.sha256_after',
    'data.srcip', 'data.srcuser', 'data.dstuser'
  ]) {
    const value = sourceValue(source, path);
    if (value != null && value !== '') rows.push([path, Array.isArray(value) ? value.join(', ') : String(value)]);
  }
  return rows;
}
function fieldTable(rows) {
  const table = document.createElement('table');
  table.className = 'evidence-table';
  const body = table.createTBody();
  for (const [name, value] of rows) row(body, [name, value]);
  return table;
}
function showResult(job) {
  const detail = select('result');
  const result = job.result;
  detail.dataset.job = job.id;
  detail.hidden = false;
  detail.replaceChildren();
  const heading = document.createElement('h2');
  heading.textContent = 'Trigger alert · ' + job.alert_id;
  detail.append(heading);
  function section(title, values) {
    const items = values.filter(Boolean);
    if (!items.length) return;
    const block = document.createElement('section');
    const label = document.createElement('h3');
    label.textContent = title;
    block.append(label);
    for (const value of items) {
      const paragraph = document.createElement('p');
      paragraph.textContent = value;
      block.append(paragraph);
    }
    detail.append(block);
  }
  section('Alert and job', [
    'Rule ID: ' + job.trigger_rule_id,
    'Job status: ' + job.status,
    job.source_index && 'Source index: ' + job.source_index,
    job.source_document_id && 'Indexer document ID (Alert Manager source_id): ' + job.source_document_id
  ]);
  section('AI assessment', [
    'Disposition: ' + (result?.suggested_disposition || 'Pending'),
    result?.summary, result?.justification
  ]);
  section('Tools used', (job.steps || []).filter(step => step.selected_tool).map(step =>
    step.selected_tool + ' — ' + step.tool_result_summary));
  const evidenceBlock = document.createElement('section');
  const evidenceHeading = document.createElement('h3');
  evidenceHeading.textContent = 'Evidence';
  evidenceBlock.append(evidenceHeading);
  const grouped = new Map();
  for (const item of job.evidence || []) {
    const entry = grouped.get(item.alert_id) || {item, reasons: []};
    if (!entry.reasons.includes(item.reason)) entry.reasons.push(item.reason);
    grouped.set(item.alert_id, entry);
  }
  function evidenceCard(alertId, entry, isTrigger) {
    const card = document.createElement('div');
    card.className = 'evidence-card';
    const title = document.createElement('h4');
    title.textContent = isTrigger ? 'Trigger alert' : 'Related Wazuh alert';
    const identity = document.createElement('p');
    identity.className = 'evidence-identity';
    identity.textContent = 'Wazuh alert ID: ' + alertId;
    card.append(title, identity);
    const reasons = entry.reasons.filter(reason => reason !== 'Original Wazuh alert.');
    if (reasons.length) {
      const note = document.createElement('p');
      note.textContent = reasons.join(' · ');
      card.append(note);
    }
    card.append(fieldTable(fieldRows(entry.item.event_json || {}, alertId)));
    return card;
  }
  const triggerEvidence = grouped.get(job.alert_id);
  if (triggerEvidence) evidenceBlock.append(evidenceCard(job.alert_id, triggerEvidence, true));
  else {
    const missing = document.createElement('p');
    missing.textContent = 'Trigger alert evidence is unavailable.';
    evidenceBlock.append(missing);
  }
  const related = [...grouped].filter(([alertId]) => alertId !== job.alert_id);
  for (const [alertId, entry] of related) evidenceBlock.append(evidenceCard(alertId, entry, false));
  if (!related.length) {
    const missing = document.createElement('p');
    missing.textContent = 'No related Wazuh alerts were collected for this job.';
    evidenceBlock.append(missing);
  }
  detail.append(evidenceBlock);
  section('Verified citations', (result?.citations || []).map(item =>
    item.alert_id + ' · "' + item.quote + '" — ' + item.relevance));
  section(result?.suggested_disposition === 'Inconclusive' ? 'Why Inconclusive' : 'Job error', [
    result?.needs_review_reason && 'Reason: ' + result.needs_review_reason,
    ...(result?.missing_or_failed_items || []), job.error
  ]);
  section('Recommended next step', [result?.recommended_response]);
  const details = document.createElement('details');
  const title = document.createElement('summary');
  title.textContent = 'Original Wazuh alert';
  const source = document.createElement('div');
  details.append(title, source);
  detail.append(details);
  detail.scrollIntoView({block: 'start'});
  details.ontoggle = async () => {
    if (!details.open || source.childElementCount) return;
    try {
      const trigger = await request('/jobs/' + job.id + '/trigger');
      const json = document.createElement('pre');
      json.textContent = JSON.stringify({
        _index: trigger.source_index,
        _id: trigger.source_document_id,
        _source: trigger.raw || {}
      }, null, 2);
      source.append(json);
    } catch (error) {
      source.textContent = error.message;
    }
  };
}
select('refresh-jobs').onclick = () => jobsList().catch(report);
for (const tab of document.querySelectorAll('[data-tab]')) tab.onclick = async () => {
  const page = tab.dataset.tab;
  select('notice').textContent = '';
  for (const other of document.querySelectorAll('[data-tab]')) other.setAttribute('aria-pressed', String(other === tab));
  select('rules-page').hidden = page !== 'rules';
  select('jobs-page').hidden = page !== 'jobs';
  select('knowledge-page').hidden = !['skills','baselines'].includes(page);
  editor.hidden = true;
  try {
    if (page === 'jobs') await jobsList();
    if (page === 'skills' || page === 'baselines') {
      kind = page;
      select('knowledge-title').textContent = tab.textContent;
      await documentsList();
    }
  } catch (error) { report(error); }
};

const previewJob = new URLSearchParams(location.search).get('job');
if (previewJob) {
  document.querySelector('[data-tab="jobs"]').click();
  request('/jobs/' + encodeURIComponent(previewJob)).then(showResult).catch(report);
}
