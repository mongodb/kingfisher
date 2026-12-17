// BEGIN finding filter builder (inline copy in docs/viewer/index.html for offline use).
function createFindingFilters(container, fields, onChange, onClear) {
  const operators = { equals: "is", contains: "contains", not_equals: "is not", not_contains: "does not contain", missing: "is empty", present: "is not empty" };
  let filters = [];
  let groups = [];

  // Keep the original spelling and order for chips and URLs. Only rebuild the
  // case-insensitive tests when the filters change, never for each finding.
  function compileFilters() {
    const byField = new Map();
    for (const { field, op, value } of filters) {
      let group = byField.get(field);
      if (!group) {
        group = { field: fields[field], include: [], exclude: [], missing: false, present: false };
        byField.set(field, group);
      }
      if (op === "missing" || op === "present") {
        group[op] = true;
      } else {
        const tests = op.startsWith("not_") ? group.exclude : group.include;
        tests.push({ exact: op.endsWith("equals"), text: value.toLowerCase() });
      }
    }
    return [...byField.values()];
  }

  function matchesAny(tests, value) {
    for (const test of tests) {
      if (test.exact ? value === test.text : value.includes(test.text)) return true;
    }
    return false;
  }

  function matchesGroup(group, record) {
    // "Missing" is an alternative inclusion. "Present" is a requirement.
    let included = !group.missing && !group.include.length;
    let present = false;
    for (const raw of group.field.values(record)) {
      if (raw == null) continue;
      const value = String(raw).toLowerCase();
      if (!value) continue;
      present = true;
      // An exclusion can veto a match on another value of this field.
      if (matchesAny(group.exclude, value)) return false;
      included ||= matchesAny(group.include, value);
      if (included && !group.exclude.length) return true;
    }
    return present ? included : !group.present && (group.missing || included);
  }

  const form = document.createElement("form");
  form.className = "finding-filter-form";
  const control = (label, tag) => {
    const wrapper = document.createElement("label");
    const title = document.createElement("span");
    title.textContent = label;
    const input = document.createElement(tag);
    input.name = `finding-filter-${label.toLowerCase()}`;
    wrapper.append(title, input);
    form.append(wrapper);
    return input;
  };
  const field = control("Field", "select");
  Object.entries(fields).forEach(([key, config]) => field.add(new Option(config.label, key)));
  const operator = control("Match", "select");
  Object.entries(operators).forEach(([key, label]) => operator.add(new Option(label, key)));
  const value = control("Value", "input");
  value.autocomplete = "off";
  value.placeholder = "Select or type a value…";
  const suggestions = document.createElement("datalist");
  suggestions.id = "finding-filter-values";
  value.setAttribute("list", suggestions.id);
  const add = document.createElement("button");
  add.type = "submit";
  add.textContent = "Add filter";
  const clear = document.createElement("button");
  clear.type = "button";
  clear.textContent = "Clear all filters";
  form.append(add, clear, suggestions);
  const help = document.createElement("p");
  help.textContent = "Any included value can match within a field. All other fields, exclusions, and search terms must match. Matching ignores case.";
  const chips = document.createElement("div");
  chips.className = "finding-filter-chips";
  chips.setAttribute("aria-label", "Applied finding filters");
  const status = document.createElement("span");
  status.setAttribute("role", "status");
  container.append(form, help, chips, status);
  function render() {
    groups = compileFilters();
    chips.replaceChildren();
    filters.forEach((filter, index) => {
      const chip = document.createElement("button");
      chip.type = "button";
      const label = `${fields[filter.field].label} ${operators[filter.op]}${filter.value ? `: ${filter.value}` : ""}`;
      chip.textContent = `${label} ×`;
      chip.setAttribute("aria-label", `Remove filter: ${label}`);
      chip.addEventListener("click", () => {
        filters.splice(index, 1);
        render();
        onChange();
        (chips.children[index] || chips.lastElementChild || add).focus();
      });
      chips.append(chip);
    });
    status.textContent = filters.length ? `${filters.length} additional filters applied` : "No additional filters";
  }
  function suggest() {
    suggestions.replaceChildren();
    (fields[field.value].options?.() || []).forEach((text) => {
      const option = document.createElement("option");
      option.value = text;
      suggestions.append(option);
    });
  }
  field.addEventListener("change", () => { value.value = ""; suggest(); });
  value.addEventListener("focus", suggest);
  operator.addEventListener("change", () => {
    value.disabled = ["missing", "present"].includes(operator.value);
  });
  form.addEventListener("submit", (event) => {
    event.preventDefault();
    const text = value.disabled ? "" : value.value.trim();
    if (!value.disabled && !text) { status.textContent = "Enter a filter value."; value.focus(); return; }
    const filter = { field: field.value, op: operator.value, value: text };
    if (!filters.some((entry) => entry.field === filter.field && entry.op === filter.op && entry.value.toLowerCase() === text.toLowerCase())) filters.push(filter);
    value.value = "";
    render();
    onChange();
    (value.disabled ? add : value).focus();
  });
  clear.addEventListener("click", () => { filters = []; render(); onClear(); onChange(); });
  render();
  return {
    get size() { return filters.length; },
    serialize: () => JSON.stringify(filters),
    restore(raw) {
      try {
        const parsed = JSON.parse(raw || "[]");
        filters = Array.isArray(parsed) ? parsed.filter((f) =>
          f && Object.hasOwn(fields, f.field) && typeof f.op === "string" &&
          Object.hasOwn(operators, f.op) && typeof f.value === "string" &&
          (["missing", "present"].includes(f.op) || f.value.trim())) : [];
      } catch (_) { filters = []; }
      render();
    },
    matches(record) {
      for (let i = 0; i < groups.length; i++) {
        if (!matchesGroup(groups[i], record)) return false;
      }
      return true;
    },
  };
}
// END finding filter builder.
