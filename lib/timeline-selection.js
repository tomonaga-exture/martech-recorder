// Take a bookmark only for visible text. Never transfer it to different text
// (e.g. after a privacy change), even if that event still occupies the same row.
function endpoint(list, node, offset) {
  if (node?.nodeType !== 3 || !list.contains(node)) return null;
  const row = node.parentElement.closest("[data-event-id]");
  if (!row) return null;
  const path = [];
  for (let child = node; child !== row; child = child.parentNode) {
    path.unshift(Array.prototype.indexOf.call(child.parentNode.childNodes, child));
  }
  return { id: row.dataset.eventId, path, text: node.data, offset };
}

function restoreEndpoint(list, mark) {
  let node = findRow(list, mark.id);
  for (const index of mark.path) node = node?.childNodes[index];
  return node?.nodeType === 3 && node.data === mark.text ? node : null;
}

function findRow(list, id) {
  return list.querySelector(`[data-event-id="${list.ownerDocument.defaultView.CSS.escape(id)}"]`);
}

export function createTimelineSelection(list, activate, refresh) {
  const doc = list.ownerDocument;
  let dragging = false;
  let pending = false;
  let press = null;
  function selectedInList() {
    const selection = doc.getSelection();
    return selection && !selection.isCollapsed &&
      (list.contains(selection.anchorNode) || list.contains(selection.focusNode));
  }
  function finishGesture(event) {
    if (press && event.type === "pointerup") {
      press.moved = press.x !== event.clientX || press.y !== event.clientY;
    }
    dragging = false;
    // Let the browser deliver click/finish its native selection first.
    if (pending) doc.defaultView.setTimeout(() => {
      if (pending && !dragging) refresh();
    }, 0);
  }
  list.addEventListener("pointerdown", event => {
    if (!event.isPrimary || event.button !== 0) return;
    dragging = true;
    press = { x: event.clientX, y: event.clientY, hadSelection: selectedInList(), moved: false };
  });
  for (const type of ["pointerup", "pointercancel", "blur"]) {
    doc.defaultView.addEventListener(type, finishGesture);
  }

  function select(row) {
    for (const previous of list.querySelectorAll(".event-row.selected")) {
      if (previous === row) continue;
      previous.classList.remove("selected");
      previous.setAttribute("aria-pressed", "false");
    }
    if (row && row.getAttribute("aria-pressed") !== "true") {
      row.classList.add("selected");
      row.setAttribute("aria-pressed", "true");
    }
  }
  function open(row) {
    select(row);
    activate(row.dataset.eventId);
  }
  list.addEventListener("click", event => {
    const row = event.target.closest("[data-event-id]");
    // A simple click inside an old selection still opens the row. Suppress
    // only the gesture creating/extending a selection, not all later clicks.
    const selecting = selectedInList() &&
      (press?.moved || !press?.hadSelection || event.detail > 1 || event.shiftKey);
    press = null;
    if (!row || event.button !== 0 || (event.detail !== 0 && selecting)) return;
    open(row);
  });
  list.addEventListener("keydown", event => {
    const row = event.target.closest("[data-event-id]");
    if (!row || event.target !== row || (event.key !== "Enter" && event.key !== " ")) return;
    event.preventDefault();
    if (!event.repeat) open(row);
  });

  return {
    select(id) { select(id ? findRow(list, id) : null); },
    canRender(live) {
      pending = live && dragging;
      return !pending;
    },
    update(patch, live) {
      const selection = doc.getSelection();
      const selected = live && selection && !selection.isCollapsed;
      const anchor = selected && endpoint(list, selection.anchorNode, selection.anchorOffset);
      const focus = selected && endpoint(list, selection.focusNode, selection.focusOffset);
      const focusedId = list.contains(doc.activeElement) && doc.activeElement.dataset.eventId;
      patch();
      if (focusedId) findRow(list, focusedId)?.focus({ preventScroll: true });
      if (!anchor || !focus) return;
      const start = restoreEndpoint(list, anchor), end = restoreEndpoint(list, focus);
      if (start && end) selection.setBaseAndExtent(start, anchor.offset, end, focus.offset);
    }
  };
}
