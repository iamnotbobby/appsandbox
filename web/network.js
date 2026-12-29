const byId = id => document.getElementById(id);

function syncNetList(list, items, key, build, setup) {
    const old = new Map(Array.from(list.children, el => [el.dataset.key, el]));
    const mode = list.contains(document.activeElement) && document.activeElement.dataset.mode, group = mode && document.activeElement.parentElement.getAttribute('aria-label');
    items.forEach((item, i) => {
        const id = JSON.stringify(key(item));
        let row = old.get(id);
        if (row) old.delete(id);
        else {
            row = document.createElement(list.tagName === 'TBODY' ? 'tr' : 'li');
            row.dataset.key = id;
            row.append(...build(item));
            setup?.(row, item);
        }
        if (list.children[i] !== row) list.insertBefore(row, list.children[i] || null);
    });
    old.forEach(el => el.remove());
    if (group && !list.contains(document.activeElement)) list.querySelector('[aria-label="' + CSS.escape(group) + '"] [data-mode="' + mode + '"]')?.focus();
}

function netEl(tag, className, ...content) {
    const el = document.createElement(tag);
    if (className) el.className = className;
    el.append(...content);
    return el;
}

function netButton(label, name, run, className, title) {
    const button = netEl('button', className, label);
    button.setAttribute('aria-label', label + ' ' + name);
    if (title) button.title = title;
    button.onclick = run;
    return button;
}

let netGroup = 0, netGroups = Math.floor(Math.random() * 1e9);
function netEdit(action, payload) {
    if (!netGroup) {
        netGroup = ++netGroups;
        setTimeout(() => { netGroup = 0; });
    }
    sendCmd(action, {...payload, group: netGroup});
}

const netPorts = item => item.port + (item.portTo ? '-' + item.portTo : '');
function netReadPorts(text) {
    const [, from, to] = text.trim().match(/^(\d{1,5})(?:\s*[-\u2013]\s*(\d{1,5}))?$/) || [], port = +from, last = to ? +to : port;
    return port >= 1 && last >= port && last <= 65535 ? {port, ...last > port && {portTo: last}} : null;
}
const netPort = item => (item.portTo ? 'ports ' : 'port ') + netPorts(item) + (item.udp ? ' (UDP)' : ' (TCP)');
const netPlural = (count, one) => count + ' ' + one + (count === 1 ? '' : 's');
const netVmName = id => netState.vms.find(vm => vm.id === id)?.name || 'Unavailable VM';

function fillNetScope(select, scope, oneVm) {
    const options = [...oneVm ? [] : [['', 'All VMs']], ...netState.vms.map(vm => [vm.id, vm.name])];
    if (scope && !netState.vms.some(vm => vm.id === scope)) options.push([scope, netVmName(scope)]);
    if (JSON.stringify(options) !== select.dataset.options) {
        select.dataset.options = JSON.stringify(options);
        select.replaceChildren(...options.map(([id, name]) => new Option(name, id)));
    }
    select.value = scope;
}

let netState = null;

function addNetSelect(cell, vm) {
    if (hostBridge.isMac || vm.networkMode !== 1 || vm.isTemplate) return;
    const select = document.createElement('select');
    const text = document.createElement('span');
    ['', ...NET_MODES].forEach((label, i) => select.add(new Option(label, i - 1)));
    select.setAttribute('aria-label', 'When ' + vm.name + ' connects to something new');
    select.onchange = () => netEdit('netVmMode', {vm: vm.id, mode: +select.value});
    cell.dataset.netVm = vm.id;
    cell.replaceChildren(text, vmIcon('chevron'), select);
    updateNetSelect(cell);
}

function updateNetSelect(cell) {
    const vm = netState?.vms.find(item => item.id === cell.dataset.netVm);
    const select = cell.querySelector('select');
    select.disabled = !vm;
    cell.firstElementChild.textContent = vm ? ['Ask', 'Allow', 'Block'][vm.mode < 0 ? netState.mode : vm.mode] : 'NAT';
    cell.title = vm ? NET_EFFECT[vm.mode < 0 ? netState.mode : vm.mode] : 'NAT';
    if (!vm) return;
    select.options[0].text = 'Default (' + NET_MODES[netState.mode].toLowerCase() + ')';
    select.value = vm.mode;
}

let inspectClicked = null;

function startInspect(vm) {
    inspectClicked = vm.id;
    sendCmd('netInspect', {vm: vm.id, on: true});
}

function addInspectButton(actions, vm) {
    if (hostBridge.isMac || vm.networkMode !== 1 || vm.isTemplate || !/^windows/i.test(vm.osType)) return;
    const button = vmAction('inspect', 'Inspect', false, () => {
        if (button.classList.contains('on')) {
            const at = button.getBoundingClientRect();
            sendCmd('netInspectMenu', {vm: vm.id, x: Math.round(at.right), y: Math.round(at.bottom + 2), width: innerWidth, height: innerHeight});
            return;
        }
        startInspect(vm);
    });
    button.dataset.inspectVm = vm.id;
    button.dataset.ready = vm.running && vm.agentOnline ? '1' : '';
    actions.append(button);
    updateInspectButton(button);
}

const ANSWER = {forget: 0, allow: 1, block: 2, save: 3};
const INSPECT = {off: 0, starting: 1, on: 2, stopping: 3};

function updateInspectButton(button) {
    const state = netState?.vms.find(item => item.id === button.dataset.inspectVm)?.inspect || INSPECT.off;
    const off = state === INSPECT.off, busy = state === INSPECT.starting || state === INSPECT.stopping;
    button.disabled = busy || off && (!netState || !button.dataset.ready);
    button.classList.toggle('on', state === INSPECT.on);
    button.classList.toggle('busy', busy);
    if (state === INSPECT.on) button.setAttribute('aria-haspopup', 'menu'); else button.removeAttribute('aria-haspopup');
    button.title = ['Inspect this VM\'s traffic', 'Starting Inspect...', 'Inspect is on', 'Stopping Inspect...'][state];
    button.setAttribute('aria-label', button.title);
}

const NET_EFFECT = ['Asks before anything new', 'Can use the whole internet', 'Only allowed sites work'];
const NET_MODES = ['Ask', 'Allow all', 'Block'];
const NET_STATUS = {never: 'Always blocked', block: 'Blocked for now', wait: 'Waiting', allow: 'Allowed for now', always: 'Always allowed'};
const NET_FILTERS = {all: ['All'], waiting: ['Waiting', 'wait'], allowed: ['Allowed', 'allow', 'always'], blocked: ['Blocked', 'block', 'never']};
const NET_COLUMNS = {
    site: ['Site', card => card.title.replace(/^\*\./, '')],
    about: ['Program or description', card => card.about],
    vm: ['VM', card => card.vmName],
    port: ['Port', card => String(card.item.port).padStart(5, '0')],
    status: ['Status', card => netStatusText(card)],
    time: ['Added', card => (card.type === 'rule' ? '' : '9') + card.time]
};
let netVm = '', netPicked = new Set(), netAnchor = '', netFilter = 'all', netSort = '', netSortDown = false, netPanel = '', netChangedTimer = 0;

const NET_TARGETS = {'this-pc': 'This PC', 'from-pc': 'From this PC', 'from-network': 'From other devices'};
const NET_LAN = {
    2: 'Port already in use on this PC',
    3: 'Your network is set to public in Windows',
    4: 'Couldn\'t change Windows Firewall',
    5: 'VPN only: your home network is set to public in Windows'
};
const NET_LAN_OPEN_ON_VPN_ONLY = 5;

const netPcPorts = rule => netPorts({port: rule.pcPort, portTo: rule.portTo && rule.pcPort + rule.portTo - rule.port});

function netWhere(rule) {
    const vm = netState.vms.find(vm => vm.id === rule.vm);
    if (rule.pc) return netState.pcAddress && netState.pcAddress + ' in the VM';
    if (rule.pcPort) return ((rule.lanState === NET_LAN_OPEN_ON_VPN_ONLY ? netState.vpnAddress : netState.lanAddress) || 'this PC') + ':' + netPcPorts(rule);
    return rule.incoming && vm?.address ? vm.address + ':' + netPorts(rule) : '';
}

function netRuleAbout(rule) {
    const at = netWhere(rule), where = at && rule.devices ? at + ', only for ' + rule.devices : at, text = rule.description || (rule.home ? 'Home network' : '');
    return where ? (text ? text + ' (at ' + where + ')' : 'At ' + where) : text;
}

const netStatusText = card => card.item.warn && card.type === 'rule' ? 'Not open' : card.item.paused ? 'Off' : NET_STATUS[card.lane];

const netIsOffDuringInspect = rule => (rule.pc || rule.home) && rule.allow && netState.vms.some(vm => vm.id === rule.vm && vm.running && vm.inspect);

function netRuleNote(rule) {
    const vm = netState.vms.find(vm => vm.id === rule.vm);
    return netIsOffDuringInspect(rule) ? 'Off while Inspect is on' : rule.incoming && vm?.running && NET_LAN[rule.lanState] || '';
}

const netScopeName = rule => rule.vm ? netVmName(rule.vm) : 'All VMs';
const netReplacedBy = rule => netState.replaced.filter(old => old.by === rule.target && old.vm === rule.vm && netPorts(old) === netPorts(rule) && old.udp === rule.udp && old.target !== rule.target).map(old => old.target).sort();
const netRuleId = ({target, port, portTo, udp, vm}) => ({target, port, ...portTo && {portTo}, udp, vm});
const netRuleOf = ({target, port, portTo, udp, allow, vm, ...rule}) => ({target, port, ...portTo && {portTo}, udp, allow, vm, ...rule.pcPort && {pcPort: rule.pcPort}, ...rule.devices && {devices: rule.devices}, ...rule.description && {description: rule.description}});

function netCards() {
    const waiting = netState.waiting.map(item => ({
        key: 'w' + item.id, type: 'waiting', lane: 'wait', item, title: item.title, vm: netState.vms.find(vm => vm.name === item.vm)?.id, vmName: item.vm,
        about: item.app || 'Unknown program', time: item.seen.slice(0, 5)
    }));
    const answers = netState.answers.map(item => ({
        key: 'a' + item.id, type: 'answer', lane: item.allow ? 'allow' : 'block', item, title: item.title, vm: item.vm, vmName: netVmName(item.vm),
        about: item.app, time: item.at
    }));
    const rules = netState.rules.slice().sort((a, b) => (b.pc || b.home || b.incoming || 0) - (a.pc || a.home || a.incoming || 0) || b.added.localeCompare(a.added)).map(rule => ({...rule, note: netRuleNote(rule), warn: !!NET_LAN[rule.lanState] && rule.lanState !== NET_LAN_OPEN_ON_VPN_ONLY, paused: netIsOffDuringInspect(rule)})).map(item => ({
        key: 'r' + JSON.stringify([item.target, netPorts(item), item.udp, item.vm]), type: 'rule', lane: item.allow ? 'always' : 'never', item, title: NET_TARGETS[item.target] || item.target, vm: item.vm, vmName: netScopeName(item),
        about: netRuleAbout(item), time: item.added
    }));
    return [...waiting, ...answers, ...rules];
}

const netCanMove = (card, lane) => card.lane !== lane && (!card.item.incoming || lane === 'wait') && (card.type === 'waiting' || card.type === 'answer' || lane === 'never' || lane === 'always' || lane === 'wait');

function netMove(card, lane) {
    if (!netCanMove(card, lane)) return;
    const allow = lane === 'allow' || lane === 'always', saved = lane === 'never' || lane === 'always', id = card.item.id;
    const change = to => netEdit('netAnswer', {id, change: ANSWER[to]});
    if (card.type === 'waiting') netEdit('netDecide', {id, allow, always: saved});
    else if (card.type === 'rule') netEdit('netRuleAdd', {...netRuleOf(card.item), allow});
    else if (lane === 'wait') change('forget');
    else {
        if (card.item.allow !== allow) change(allow ? 'allow' : 'block');
        if (saved) change('save');
    }
}

function netMoveAll(cards, lane) {
    cards.filter(card => netCanMove(card, lane)).forEach(card => {
        if (card.type === 'rule' && lane === 'wait') netEdit('netRuleRemove', netRuleId(card.item));
        else netMove(card, lane);
    });
    if (netPanel === 'details') netShowPanel('');
}

const NET_CHANGE = {rule: 1, removed: 2, description: 3, mode: 4, answer: 5, copy: 6};

function netChangeText({kind, vm, target, mode, more}) {
    const name = {'from-pc': 'connections from this PC', 'from-network': 'connections from other devices'}[target] || NET_TARGETS[target] || target, did = mode === 1 ? 'llowed ' : 'locked ';
    const text = {
        [NET_CHANGE.rule]: (mode === 1 ? 'Always a' : 'Always b') + did + name,
        [NET_CHANGE.removed]: 'Removed the rule for ' + name,
        [NET_CHANGE.description]: 'Changed the description of ' + name,
        [NET_CHANGE.mode]: (vm ? netVmName(vm) : 'All VMs') + ' set to ' + (NET_MODES[mode] || 'Default'),
        [NET_CHANGE.answer]: mode < 0 ? 'Forgot the answer for ' + name : (mode === 1 ? 'A' : 'B') + did + name + ' for now',
        [NET_CHANGE.copy]: 'Went back to "' + name + '"'
    }[kind];
    return text + (more ? ' and ' + more + ' more' : '');
}

function netUndo(redo) {
    if (netState && (redo ? netState.redo : netState.undo)) sendCmd(redo ? 'netRedo' : 'netUndo');
}

function showNetSteps(before) {
    const {undo, redo} = netState, line = byId('net-changed'), was = before && {undo: JSON.stringify(before.undo), redo: before.redo?.id};
    [['net-undo', 'Undo', undo, 'Ctrl+Z'], ['net-redo', 'Redo', redo, 'Ctrl+Y']].forEach(([id, name, step, keys]) => {
        byId(id).disabled = !step;
        byId(id).title = name + (step ? ': ' + netChangeText(step) : '') + ' (' + keys + ')';
    });
    if (!was || was.undo === JSON.stringify(undo) && was.redo === redo?.id) return;
    const undone = redo && !(before.redo && undo && undo.id > (before.undo?.id || 0));
    clearTimeout(netChangedTimer);
    if (undone) line.replaceChildren('Undone: ' + netChangeText(redo) + '. ', netButton('Redo', netChangeText(redo), () => netUndo(true), 'net-link'));
    else if (undo) line.replaceChildren(netChangeText(undo) + '. ', netButton('Undo', netChangeText(undo), () => netUndo(false), 'net-link'));
    else line.replaceChildren();
    netChangedTimer = setTimeout(() => line.replaceChildren(), 15000);
}

function showNetCopies() {
    syncNetList(byId('net-copy-rows'), netState.copies, copy => copy, ({id, name, saved, rules}) => {
        const remove = netButton('Delete', name, () => {
            if (remove.dataset.sure) sendCmd('netCopyDelete', {id});
            else { remove.dataset.sure = '1'; remove.textContent = 'Delete it?'; remove.setAttribute('aria-label', 'Really delete ' + name + '?'); }
        });
        remove.onblur = () => { delete remove.dataset.sure; remove.textContent = 'Delete'; remove.setAttribute('aria-label', 'Delete ' + name); };
        return [netEl('b', '', name), netEl('small', '', netPlural(rules, 'rule') + ', saved ' + saved), netButton('Restore', name, () => netEdit('netCopyRestore', {id})), remove];
    });
}

function onNetworkCopyResult({done, problem}) {
    byId('net-copy-problem').textContent = problem;
    if (problem) return;
    if (done === 'save') byId('net-copy-name').value = '';
    if (done !== 'restore' && netPanel === 'copies') byId('net-copy-name').focus();
}

function netSwitch(vm, onlyModes) {
    const now = vm ? vm.mode : netState.mode, group = netEl('div', 'net-switch');
    group.setAttribute('role', 'radiogroup');
    group.setAttribute('aria-label', 'New connections from ' + (vm ? vm.name : 'all VMs'));
    const effective = vm && now < 0 ? netState.mode : now;
    [...vm && !onlyModes ? [-1] : [], 0, 1, 2].forEach(mode => {
        const button = netEl('button', '', mode < 0 ? 'Default' : NET_MODES[mode]);
        button.setAttribute('role', 'radio');
        button.setAttribute('aria-checked', mode === (onlyModes ? effective : now));
        button.dataset.mode = mode;
        button.title = mode < 0 ? 'Same as All VMs (' + NET_MODES[netState.mode].toLowerCase() + ')' : NET_EFFECT[mode] + (mode === 1 && !vm ? ', until App Sandbox closes' : '');
        button.onclick = () => vm ? netEdit('netVmMode', {vm: vm.id, mode}) : netEdit('netMode', {mode});
        group.append(button);
    });
    return group;
}

function showNetVms() {
    const list = [{id: '', name: 'All VMs'}, ...netState.vms], picked = netState.vms.find(vm => vm.id === netVm);
    const facts = vm => {
        const waiting = netState.waiting.filter(item => !vm.id || item.vm === vm.name).length, mode = vm.mode ?? netState.mode;
        return [NET_MODES[mode < 0 ? netState.mode : mode], vm.running === false && 'off', vm.inspect === INSPECT.on && 'Inspect on', waiting && waiting + ' waiting'].filter(Boolean).join(', ');
    };
    syncNetList(byId('net-vms'), list, vm => [vm.id, vm.name], vm => {
        const name = netEl('button', '', netEl('b', '', vm.name), netEl('small', ''));
        name.onclick = () => { netVm = vm.id; showNetBoard(); };
        return [name];
    });
    list.forEach((vm, i) => {
        const button = byId('net-vms').children[i].firstElementChild;
        button.setAttribute('aria-pressed', vm.id === netVm);
        button.lastElementChild.textContent = facts(vm);
    });
    syncNetList(byId('net-vm-mode'), [picked || null], vm => [vm, netState.mode], vm => {
        const row = [netEl('span', 'net-label', 'New connections'), netSwitch(vm)];
        if (vm) {
            const inspect = netButton(['Inspect', 'Starting...', 'Stop Inspect', 'Stopping...'][vm.inspect], vm.name, () => vm.inspect ? sendCmd('netInspect', {vm: vm.id, on: false}) : startInspect(vm), '',
                'Apps that reject mitmproxy\'s certificate won\'t connect.');
            inspect.disabled = vm.inspect % 2 === 1 || !vm.inspect && !vm.canInspect;
            row.push(inspect);
            if (vm.inspect === INSPECT.on) row.push(netButton('View traffic', vm.name, () => sendCmd('netInspectView', {vm: vm.id})));
        }
        return row;
    });
}

Object.entries(NET_FILTERS).forEach(([id, [name]]) => {
    const button = netEl('button', '', name, ' ', netEl('span', ''));
    button.dataset.filter = id;
    button.onclick = () => { netFilter = id; showNetBoard(); };
    byId('net-filters').append(button);
});
byId('net-all').append(netButton('Block all', 'waiting', () => netDecideAll(false)), netButton('Allow all', 'waiting', () => netDecideAll(true)));
Object.entries(NET_COLUMNS).forEach(([id, [name]]) => {
    const cell = netEl('th', 'net-' + id, netEl('button', '', name));
    cell.scope = 'col';
    cell.firstChild.onclick = () => {
        if (netSort === id && netSortDown) netSort = '';
        else { netSortDown = netSort === id; netSort = id; }
        showNetBoard();
    };
    byId('net-columns').append(cell);
});

function netFound() {
    const text = byId('net-search').value.trim().toLowerCase();
    return netCards().filter(card => !netVm || card.vm === netVm || card.type === 'rule' && !card.vm)
        .filter(card => [card.title, card.about, card.vmName, card.item.note, card.item.app, netPort(card.item), ...card.type === 'rule' ? [card.item.target, card.item.home && 'Home network', ...netReplacedBy(card.item)] : []].join(' ').toLowerCase().includes(text));
}

function netVisibleCards(found = netFound()) {
    const cards = netFilter === 'all' ? found : found.filter(card => NET_FILTERS[netFilter].includes(card.lane));
    if (!netSort) return cards;
    const value = NET_COLUMNS[netSort][1], way = netSortDown ? -1 : 1;
    return cards.sort((a, b) => way * (value(a) || '').localeCompare(value(b) || ''));
}

function netDecideAll(allow) {
    netMoveAll(netVisibleCards().filter(card => card.type === 'waiting'), allow ? 'allow' : 'block');
}

function netRowCells(card) {
    const {item} = card, replaced = card.type === 'rule' ? netReplacedBy(item).length : 0, status = netEl('td', 'net-status-cell');
    const cell = (id, ...content) => netEl('td', 'net-' + id, ...content);
    status.append(...card.type === 'waiting'
        ? [netButton('Block', item.title, () => netMoveAll([card], 'block')), netButton('Allow', item.title, () => netMoveAll([card], 'allow'))]
        : [netStatusText(card)]);
    const site = cell('site', netEl('b', '', card.title)), about = cell('about', card.about || '');
    if (item.note) site.append(netEl('small', item.warn ? 'net-alert' : '', item.note));
    if (replaced) site.append(netEl('small', '', 'replaces ' + replaced));
    site.title = [card.title, item.note].filter(Boolean).join('\n');
    about.title = item.path || card.about || '';
    return [site, about, cell('vm', card.vmName), cell('port', netPorts(item) + (item.udp ? ' UDP' : '')), status, cell('time', card.time)];
}

function showNetBoard() {
    if (!netState) return;
    if (netVm && !netState.vms.some(vm => vm.id === netVm)) netVm = '';
    const focused = document.activeElement.closest?.('#net-rows tr')?.dataset.card, found = netFound(), cards = netVisibleCards(found), rows = byId('net-rows');
    showNetVms();
    syncNetList(rows, cards, card => [card, card.type === 'rule' && netReplacedBy(card.item)], netRowCells, (row, card) => {
        row.dataset.card = card.key;
        row.dataset.status = card.lane;
        if (netStatusText(card) !== NET_STATUS[card.lane]) row.dataset.closed = '';
        row.tabIndex = -1;
    });
    netPicked = new Set(cards.map(card => card.key).filter(key => netPicked.has(key)));
    for (const row of rows.children) row.setAttribute('aria-selected', netPicked.has(row.dataset.card));
    if (focused && !document.activeElement.closest?.('#net-rows tr')) netRow(focused)?.focus({preventScroll: true});
    if (rows.firstElementChild && !rows.querySelector('tr[tabindex="0"]')) rows.firstElementChild.tabIndex = 0;
    document.querySelectorAll('#net-filters button').forEach(button => {
        const id = button.dataset.filter;
        button.setAttribute('aria-pressed', id === netFilter);
        button.lastElementChild.textContent = id === 'all' ? found.length : found.filter(card => NET_FILTERS[id].includes(card.lane)).length;
    });
    [...byId('net-columns').children].forEach((cell, i) => cell.setAttribute('aria-sort', Object.keys(NET_COLUMNS)[i] !== netSort ? 'none' : netSortDown ? 'descending' : 'ascending'));
    const waiting = cards.filter(card => card.type === 'waiting').length;
    byId('net-all').hidden = waiting < 2;
    ['Block ', 'Allow '].forEach((text, i) => { byId('net-all').children[i].textContent = text + waiting + ' waiting'; });
    byId('net-empty').hidden = cards.length > 0;
    byId('net-empty').textContent = netCards().length ? 'No matches.' : 'Nothing here yet.';
    if (netPanel === 'details' && !netPicked.size) netShowPanel('');
    else if (netPanel === 'details') showNetDetails();
    showNetCombine();
}

const netRow = key => [...byId('net-rows').children].find(row => row.dataset.card === key);
const NET_PANELS = {details: 'net-details', combine: 'net-combine-box', copies: 'net-copies', add: 'net-add', settings: 'net-settings'};

function netShowPanel(name) {
    netPanel = name;
    if (name !== 'details') {
        netPicked.clear();
        for (const row of byId('net-rows').children) row.setAttribute('aria-selected', false);
    }
    byId('net-side').hidden = !name;
    Object.entries(NET_PANELS).forEach(([key, id]) => { byId(id).hidden = key !== name; });
    [['net-new', 'add'], ['net-combine', 'combine'], ['net-tab-copies', 'copies'], ['net-tab-settings', 'settings']].forEach(([id, key]) => byId(id).setAttribute('aria-expanded', key === name));
    if (name !== 'add') netAdding = 0;
}

const netTogglePanel = name => netShowPanel(netPanel === name ? '' : name);

function netPick(key, event) {
    const keys = [...byId('net-rows').children].map(row => row.dataset.card), from = keys.indexOf(netAnchor), to = keys.indexOf(key);
    if (event.shiftKey && from >= 0) netPicked = new Set(keys.slice(Math.min(from, to), Math.max(from, to) + 1));
    else {
        const only = netPicked.size === 1 && netPicked.has(key);
        if (event.ctrlKey) netPicked.has(key) ? netPicked.delete(key) : netPicked.add(key);
        else netPicked = new Set(only ? [] : [key]);
        netAnchor = key;
    }
    netShowPanel(netPicked.size ? 'details' : '');
    showNetBoard();
}

function netSeenDevices(rule) {
    const box = netEl('dd', 'net-seen'), listed = (rule.devices || '').split(', ').filter(Boolean);
    rule.tried.forEach(({address, time, refused}) => {
        const line = netEl('div', '', address + (refused ? ' refused ' : ' connected ') + time);
        if (refused && listed.length && listed.length < 8 && !listed.includes(address)) line.append(netButton('Allow', address, () => netEdit('netRuleAdd', {...netRuleOf(rule), devices: [...listed, address].join(', ')})));
        box.append(line);
    });
    return box;
}

function showNetDetails() {
    const cards = netCards().filter(card => netPicked.has(card.key)), card = cards[0], one = cards.length === 1, box = byId('net-details');
    const signature = JSON.stringify([cards, netState.vms.map(vm => [vm.id, vm.name]), netState.replaced, netState.pcAddress, netState.lanAddress, netState.vpnAddress]);
    const typing = [...box.querySelectorAll('input')].find(field => field === document.activeElement);
    if (box.dataset.signature === signature || typing && typing.value !== typing.defaultValue && box.dataset.card === card.key) return;
    box.dataset.signature = signature;
    box.dataset.card = card.key;
    const {item} = card, rule = one && card.type === 'rule', replaced = rule ? netReplacedBy(item) : [], moves = netEl('div', 'net-moves');
    const rules = cards.filter(card => card.type === 'rule').length, undo = !rules ? 'Forget' + (one ? ' answer' : '') : rules === cards.length ? 'Remove rule' + (one ? '' : 's') : 'Remove';
    [['block', 'Block for now'], ['allow', 'Allow for now'], ['never', 'Always block'], ['always', 'Always allow'], ['wait', undo]]
        .filter(([lane]) => cards.some(card => netCanMove(card, lane))).forEach(([lane, text]) => moves.append(netButton(text, one ? card.title : cards.length + ' selected', () => netMoveAll(cards, lane))));
    if (!one) {
        box.replaceChildren(netEl('h4', '', cards.length + ' selected'), netEl('p', '', cards.map(card => card.title).join(', ')), moves);
        return;
    }
    if (replaced.length) moves.append(netButton('Split', card.title, () => netEdit('netRuleSplit', netRuleId(item))));
    const facts = netEl('dl', ''), content = [netEl('h4', '', card.title), facts];
    [['Status', netStatusText(card)], ['Program', [item.app, item.about && '(' + item.about + ')'].filter(Boolean).join(' ') || !rule && 'Unknown'], ['Location', item.path], ['Started by', item.parent], ['Address', item.address || rule && netWhere(item)],
        ['On your VPN', item.lanState === 1 && netState.vpnAddress && netState.vpnAddress + ':' + netPcPorts(item)],
        ['Only for', item.devices], [item.incoming ? 'Port in VM' : 'Port', netPorts(item) + (item.udp ? ' (UDP' : ' (TCP') + ')'], ['About', item.note || item.home && 'Home network'], ['VM', !rule && card.vmName], ['Asked at', item.seen], ['Answered', item.at], ['Added', item.added], ['Replaces', replaced.join(', ')]
    ].forEach(([name, value]) => { if (value) facts.append(netEl('dt', '', name), netEl('dd', '', value)); });
    if (item.tried?.length) facts.append(netEl('dt', '', 'Devices'), netSeenDevices(item));
    if (rule) {
        const scope = netEl('select', ''), note = netEl('input', '');
        note.type = 'text';
        note.maxLength = 200;
        note.defaultValue = item.description || '';
        note.onchange = () => netEdit('netRuleDescribe', {...netRuleId(item), description: note.value.trim()});
        note.onkeydown = event => { if (event.key === 'Enter') note.blur(); };
        fillNetScope(scope, item.vm, item.home || item.pc || item.incoming);
        scope.setAttribute('aria-label', 'VMs that use this rule');
        scope.onchange = () => netEdit('netRuleMove', {...netRuleOf(item), to: scope.value});
        content.push(netEl('label', '', 'Description', note));
        if (item.pcPort) {
            const devices = netEl('input', ''), problem = netEl('p', 'field-warn');
            devices.type = 'text';
            devices.maxLength = 200;
            devices.placeholder = 'All devices';
            devices.defaultValue = item.devices || '';
            devices.onchange = () => {
                const list = netTidyDevices(devices.value);
                problem.textContent = list === null ? NET_RULE_PROBLEMS.devices : '';
                if (list !== null && list !== (item.devices || '')) netEdit('netRuleAdd', {...netRuleOf(item), devices: list});
            };
            devices.onkeydown = event => { if (event.key === 'Enter') devices.blur(); };
            problem.setAttribute('aria-live', 'polite');
            content.push(netEl('label', '', 'Only these devices', devices), problem);
        }
        content.push(netEl('label', '', 'For', scope));
    }
    box.replaceChildren(...content, moves);
}

byId('net-rows').addEventListener('click', event => {
    const row = event.target.closest('tr');
    if (row && !event.target.closest('button')) netPick(row.dataset.card, event);
});
byId('net-rows').addEventListener('focusin', event => {
    for (const row of byId('net-rows').children) row.tabIndex = row.contains(event.target) ? 0 : -1;
});
byId('net-rows').addEventListener('keydown', event => {
    const row = event.target;
    if (row.tagName !== 'TR') return;
    const next = {ArrowDown: row.nextElementSibling, ArrowUp: row.previousElementSibling, Home: row.parentElement.firstElementChild, End: row.parentElement.lastElementChild}[event.key];
    if (next) {
        next.focus();
        if (event.shiftKey) { if (!netPicked.size) netAnchor = row.dataset.card; netPick(next.dataset.card, event); }
    } else if (event.key === 'Enter' || event.key === ' ') netPick(row.dataset.card, event);
    else if (event.key === 'a' && event.ctrlKey) {
        netPicked = new Set([...row.parentElement.children].map(row => row.dataset.card));
        netShowPanel('details');
        showNetBoard();
    } else if (event.key === 'Delete') netMoveAll(netCards().filter(card => netPicked.size ? netPicked.has(card.key) : card.key === row.dataset.card), 'wait');
    else return;
    event.preventDefault();
});

function openNetwork(panel) {
    byId('net-overlay').classList.add('active');
    byId('net-folder-problem').textContent = byId('net-copy-problem').textContent = '';
    netShowPanel(panel === 'settings' ? 'settings' : '');
    netFilter = 'all';
    showNetBoard();
    (byId('net-rows').querySelector('[data-status="wait"]') || byId('net-close')).focus();
}

function closeNetwork() {
    byId('net-overlay').classList.remove('active');
    byId('net-status').focus();
}

function onNetworkState(msg) {
    const before = netState;
    netState = msg;
    showNetSteps(before);
    showNetCopies();
    document.querySelectorAll('#vm-grid [data-inspect-vm]').forEach(updateInspectButton);
    const clicked = msg.vms.find(vm => vm.id === inspectClicked);
    if (clicked?.inspect === INSPECT.on) inspectClicked = null;
    if (clicked && (clicked.inspectProblem || clicked.inspectSetup) && !clicked.inspect) {
        inspectClicked = null;
        openNetwork();
        if (clicked.inspectSetup && !clicked.inspectProblem) sendCmd('netInspectSetup', {vm: clicked.id});
    }
    document.querySelectorAll('#vm-grid [data-net-vm]').forEach(updateNetSelect);
    const button = byId('net-status');
    const bad = !msg.ok || msg.unfiltered > 0;
    button.hidden = false;
    const used = msg.vms.length ? msg.vms.map(vm => vm.mode < 0 ? msg.mode : vm.mode) : [msg.mode];
    const mixed = new Set(used).size > 1;
    button.className = bad ? 'bad' : used.includes(1) || msg.waiting.length ? 'open' : '';
    button.firstElementChild.textContent = !msg.ok ? 'Not protected' : msg.waiting.length ? msg.waiting.length + ' waiting' : 'Firewall: ' + (mixed ? 'mixed' : NET_MODES[used[0]].toLowerCase());
    byId('net-notice').textContent = [
        msg.ok ? '' : msg.problem,
        msg.notice,
        msg.unfiltered ? 'A running VM isn\'t on NAT, so it isn\'t filtered.' : ''
    ].filter(Boolean).join(' ');
    byId('net-foot').hidden = bad;
    byId('net-popups').checked = msg.popups;
    const captures = byId('net-captures');
    captures.checked = msg.captures;
    captures.disabled = msg.vms.some(vm => vm.inspect);
    const remove = byId('net-captures-delete');
    remove.hidden = !msg.savedCaptures;
    remove.disabled = captures.disabled;
    byId('net-locked').hidden = !captures.disabled;
    remove.textContent = 'Delete saved traffic (' + netPlural(msg.savedCaptures, 'file') + ')';
    document.querySelector('#net-folder span').textContent = msg.folder;
    byId('net-folder-default').hidden = !msg.folderPicked;
    ['net-folder-default', 'net-folder-pick'].forEach(id => { byId(id).disabled = captures.disabled; });
    byId('net-inspect-problem').textContent = msg.vms.filter(vm => vm.inspectProblem).map(vm => vm.name + ': ' + vm.inspectProblem.replace(/[.]?$/, '.')).join(' ');
    byId('net-inspect-setup').textContent = msg.vms.filter(vm => vm.inspectSetup && !vm.inspect).map(vm => vm.name + ': to set up Inspect, copy the files from the folder that opened into tools/vm-helper in the VM, add the WireGuard .msi, then run setup.ps1 as administrator. If that\'s done, sign in to the VM and try again.').join(' ');
    showNetBoard();
    showNetStrip();
}

function showNetStrip() {
    if (!netState) return;
    const strip = byId('net-strip'), swarm = byId('vm-section').classList.contains('workspace'), running = netState.vms.filter(vm => vm.running), was = strip.offsetHeight;
    strip.hidden = swarm ? !running.length : !netState.waiting.length;
    byId('net-strip-vms').hidden = !swarm;
    syncNetList(byId('net-strip-vms'), running, vm => [vm.id, vm.name, vm.mode, netState.mode], vm => [netEl('span', '', vm.name), netSwitch(vm, true)]);
    syncNetList(byId('net-strip-waiting'), netState.waiting, item => item, item => {
        const card = netCards().find(card => card.key === 'w' + item.id), about = netEl('span', '', item.title, ' ', netEl('small', '', (item.app || 'Unknown program') + ' in ' + item.vm));
        about.title = [item.title, netPort(item), item.app, item.path, item.note].filter(Boolean).join('\n');
        return [about, netButton('Block', item.title, () => netMove(card, 'block')), netButton('Allow', item.title, () => netMove(card, 'allow')), netButton('Always allow', item.title, () => netMove(card, 'always'))];
    });
    byId('net-strip-none').hidden = netState.waiting.length > 0;
    document.querySelectorAll('#vm-grid .vm-entry').forEach(entry => {
        const count = netState.waiting.filter(item => item.vm === entry.getAttribute('aria-label')).length;
        if (count) entry.dataset.netWaiting = count + ' waiting'; else delete entry.dataset.netWaiting;
    });
    if (!swarm && was !== strip.offsetHeight && minSizeReported) reportMinSize();
}
new MutationObserver(showNetStrip).observe(byId('vm-section'), {attributes: true, attributeFilter: ['class']});

function netSite(text) {
    return text.trim().toLowerCase().replace(/^https?:\/\//, '').replace(/[\/?#].*$/, '');
}

function netCombinable() {
    const base = rule => rule.target.replace(/^\*\./, ''), groups = new Map();
    netState.rules.filter(rule => rule.domain && rule.target !== rule.domain).forEach(rule => {
        const key = JSON.stringify([rule.domain, netPorts(rule), rule.udp, rule.allow, rule.vm]);
        groups.set(key, [...groups.get(key) || [], rule]);
    });
    return [...groups.values()].filter(rules => rules.length > 1).map(rules => {
        const parents = rules.map(rule => (rule.target.startsWith('*.') ? base(rule) : rule.target.slice(rule.target.indexOf('.') + 1)).split('.').reverse());
        const same = parents[0].findIndex((label, i) => parents.some(labels => labels[i] !== label));
        const shared = (same < 0 ? parents[0] : parents[0].slice(0, same)).slice().reverse().join('.');
        const {port, portTo, udp, allow, vm} = rules[0];
        return {target: '*.' + shared, port, ...portTo && {portTo}, udp, allow, vm, replaces: rules.map(rule => rule.target).filter(target => target !== '*.' + shared).sort()};
    }).filter(({target, port, portTo, udp, allow, replaces}) => !netState.rules.some(rule => rule.allow !== allow && netPorts(rule) === netPorts({port, portTo}) && rule.udp === udp &&
        (allow ? rule.target === target || replaces.includes(rule.target) : ('.' + base(rule)).endsWith(target.slice(1)))));
}

function showNetCombine() {
    const groups = netCombinable(), button = byId('net-combine');
    button.hidden = !groups.length;
    button.textContent = 'Combine (' + groups.length + ')';
    if (netPanel === 'combine' && !groups.length) netShowPanel('');
    syncNetList(byId('net-combine-rows'), groups, group => [group, netScopeName(group)], group => {
        const {target, allow, vm, replaces} = group;
        return [netEl('b', '', target), netEl('small', '', (allow ? 'Always allow' : 'Always block') + ', ' + netPort(group) + ', ' + netScopeName(group) + '. Replaces ' + replaces.join(', ')),
            netButton('Combine', target, () => netEdit('netRuleCombine', {target, port: group.port, ...group.portTo && {portTo: group.portTo}, udp: group.udp, allow, vm}))];
    });
}

const NET_KINDS = {
    site: {label: 'Address', example: 'example.com', port: 443, hint: '*.example.com covers every site under it.'},
    home: {label: 'IP address', example: '192.168.1.20', port: '', hint: 'Off while Inspect is on.'},
    pc: {port: '', hint: 'Off while Inspect is on.'},
    frompc: {port: '', hint: 'Allow the port in the VM\'s firewall too.'},
    fromnetwork: {port: '', hint: 'Any device on your network or VPN can connect unless you list some. Allow the port in the VM\'s firewall too.'}
};
const NET_KIND_TARGETS = {pc: 'this-pc', frompc: 'from-pc', fromnetwork: 'from-network'};
let netAdding = 0, netAddFailed = '';

function showNetKind() {
    const kind = byId('net-kind').value, {label, example, port, hint} = NET_KINDS[kind];
    const target = byId('net-target'), scope = byId('net-scope'), pc = !!NET_KIND_TARGETS[kind], network = kind === 'fromnetwork', pcPort = byId('net-pc-port'), devices = byId('net-devices');
    target.hidden = target.disabled = byId('net-target-label').hidden = pc;
    byId('net-target-label').textContent = label || '';
    target.placeholder = example || '';
    byId('net-port').value = port;
    byId('net-port-label').textContent = network || kind === 'frompc' ? 'Port in the VM' : 'Port';
    pcPort.hidden = pcPort.disabled = byId('net-pc-port-label').hidden = !network;
    pcPort.value = pcPort.dataset.own = devices.value = '';
    devices.hidden = devices.disabled = byId('net-devices-label').hidden = !network;
    byId('net-pc-port-label').textContent = 'Port on this PC';
    byId('net-proto').value = '0';
    byId('net-add-hint').textContent = hint;
    byId('net-add-block').hidden = kind !== 'site';
    byId('net-warn').textContent = '';
    fillNetScope(scope, kind === 'site' ? netVm : '', kind !== 'site');
    if (kind !== 'site') scope.value = netVm || netState.vms.find(vm => vm.running)?.id || netState.vms[0]?.id || '';
}

function showNetAdd(kind) {
    netShowPanel('add');
    byId('net-kind').value = NET_KINDS[kind] ? kind : 'site';
    byId('net-target').value = byId('net-description').value = '';
    showNetKind();
    byId('net-kind').focus();
}

byId('net-close').onclick = closeNetwork;
byId('net-side-close').onclick = () => netShowPanel('');
byId('net-search').oninput = showNetBoard;
byId('net-combine').onclick = () => netTogglePanel('combine');
byId('net-tab-settings').onclick = () => netTogglePanel('settings');
byId('net-undo').onclick = () => netUndo(false);
byId('net-redo').onclick = () => netUndo(true);
byId('net-tab-copies').onclick = () => {
    netTogglePanel('copies');
    byId('net-copy-problem').textContent = '';
    if (netPanel === 'copies') byId('net-copy-name').focus();
};
byId('net-copy-form').addEventListener('submit', event => {
    event.preventDefault();
    sendCmd('netCopySave', {name: byId('net-copy-name').value.trim()});
});
byId('net-new').onclick = () => netPanel === 'add' ? netShowPanel('') : showNetAdd();
byId('net-foot-add').onclick = () => showNetAdd('pc');
byId('net-kind').onchange = showNetKind;
byId('net-popups').onchange = event => sendCmd('netPopups', {on: event.target.checked});
byId('net-captures').onchange = event => sendCmd('netCaptures', {on: event.target.checked});
byId('net-captures-delete').onclick = () => sendCmd('netCapturesDelete');
byId('net-port').oninput = () => {
    const ports = netReadPorts(byId('net-port').value);
    byId('net-warn').textContent = '';
    byId('net-pc-port-label').textContent = ports?.portTo ? 'First port on this PC' : 'Port on this PC';
    if (!byId('net-pc-port').dataset.own) byId('net-pc-port').value = ports ? ports.port : '';
};
byId('net-pc-port').oninput = event => { event.target.dataset.own = event.target.value; };
byId('net-target').oninput = () => { byId('net-warn').textContent = ''; };
byId('net-add').addEventListener('submit', event => {
    event.preventDefault();
    const proto = byId('net-proto').value, kind = byId('net-kind').value, ports = netReadPorts(byId('net-port').value);
    if (!ports) {
        byId('net-warn').textContent = 'Enter a port or a range like 8000-8010.';
        byId('net-port').focus();
        return;
    }
    const description = byId('net-description').value.trim();
    const rule = {
        ...description && {description},
        target: NET_KIND_TARGETS[kind] || netSite(byId('net-target').value),
        ...kind === 'fromnetwork' && {pcPort: +byId('net-pc-port').value, devices: byId('net-devices').value.trim()},
        vm: byId('net-scope').value,
        ...ports,
        allow: event.submitter?.value !== '0'
    };
    netAdding = proto === '2' ? 2 : 1;
    netAddFailed = '';
    if (proto !== '1') netEdit('netRuleAdd', {...rule, udp: false});
    if (proto !== '0') netEdit('netRuleAdd', {...rule, udp: true});
});

const NET_RULE_PROBLEMS = {
    homeVm: 'That\'s on your home network. Pick "A device on your home network" above.',
    pcVm: 'Pick a VM.',
    inVm: 'Pick a VM.',
    vmPort: 'App Sandbox already uses that port in the VM.',
    devices: 'Enter up to 8 home network or VPN addresses, separated by commas.',
    manyPorts: 'You can open up to 500 ports in total.',
    lastPort: 'That goes past port 65535.',
    usedPort: 'Another rule already uses that port.',
    pcPort: 'No rule needed, UDP 53 and 67 are already open.',
    pc: 'That\'s this PC. Pick "This PC" above.'
};

function netTidyDevices(text) {
    const list = text.split(/[\s,;]+/).filter(Boolean);
    return list.length <= 8 && list.every(ip => /^(10|100|172|192)(\.(0|[1-9]\d{0,2})){3}$/.test(ip) && ip.split('.').every(part => +part < 256)) ? list.join(', ') : null;
}

function onNetworkRuleResult({ok, why}) {
    if (!netAdding) {
        const line = document.querySelector('#net-details .field-warn');
        if (line && !ok) line.textContent = NET_RULE_PROBLEMS[why] || '';
        return;
    }
    netAdding--;
    if (!ok) netAddFailed = NET_RULE_PROBLEMS[why] || 'Enter a site or an IPv4 address that isn\'t a VM.';
    byId('net-warn').textContent = netAddFailed;
    if (netAdding || netAddFailed) return;
    byId('net-search').value = '';
    netShowPanel('');
    showNetBoard();
    byId('net-new').focus();
}

function onNetworkFolderResult(problem) { byId('net-folder-problem').textContent = problem; }

if (hostBridge.isWebView2) window.chrome.webview.addEventListener('message', event => {
    const msg = event.data;
    if (msg && msg.type === 'network') onNetworkState(msg);
    else if (msg && msg.type === 'networkRuleResult') onNetworkRuleResult(msg);
    else if (msg && msg.type === 'networkCopyResult') onNetworkCopyResult(msg);
    else if (msg && msg.type === 'networkFolderResult') onNetworkFolderResult(msg.problem);
});

Object.entries({
    'net-overlay': () => closeNetwork(),
    'mcp-overlay': () => closeMcpDetails(),
    'log-overlay': () => closeLog(),
    'modal-overlay': () => modalResolve(false),
    'prereq-overlay': () => {
        const button = document.querySelector('#prereq-buttons button:not(.primary)');
        if (button?.getClientRects().length) button.click();
    }
}).forEach(([id, close]) => {
    const overlay = byId(id);
    let backdropPress = false;
    overlay.addEventListener('mousedown', event => { backdropPress = event.target === overlay; });
    overlay.addEventListener('click', event => {
        if (backdropPress && event.target === overlay) close();
        backdropPress = false;
    });
});

document.addEventListener('keydown', event => {
    const overlay = byId('net-overlay');
    if (!overlay.classList.contains('active')) return;
    if (event.key === 'Escape') {
        event.stopPropagation();
        const edited = event.target.closest?.('#net-details input');
        if (edited) edited.value = edited.defaultValue;
        if (netPanel) netShowPanel('');
        else closeNetwork();
    } else if (event.ctrlKey && !event.altKey && /^[zy]$/i.test(event.key) && !event.target.closest?.('input:not([type="checkbox"])')) {
        event.preventDefault();
        event.stopPropagation();
        if (!event.repeat) netUndo(event.shiftKey || event.key.toLowerCase() === 'y');
    } else if (event.key === 'Tab') {
        event.stopPropagation();
        trapModalFocus(event, overlay);
    }
}, true);
