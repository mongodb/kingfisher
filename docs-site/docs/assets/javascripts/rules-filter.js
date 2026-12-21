// Client-side search/filter for the rules catalog table.
// Material's `navigation.instant` feature swaps page bodies without firing
// DOMContentLoaded, so we subscribe to the `document$` observable it exposes
// and re-wire the handler every time a new page is rendered.
function initRulesFilter() {
  const table = document.querySelector(".rules-table");
  if (!table) return;

  const input = document.querySelector(".rules-search");
  const countEl = document.querySelector(".rules-count");
  const tbody = table.querySelector("tbody");

  if (table.dataset.rulesFilterBound === "1") return;
  table.dataset.rulesFilterBound = "1";

  const headers = Array.from(table.querySelectorAll("thead th"));
  function columnIndex(name, fallback) {
    const idx = headers.findIndex(function (th) {
      return th.textContent.trim().toLowerCase() === name;
    });
    return idx >= 0 ? idx : fallback;
  }
  const sourceCol = columnIndex("source", -1);
  const confidenceCol = columnIndex("confidence", sourceCol >= 0 ? 2 : 1);
  const validationCol = columnIndex("validation", sourceCol >= 0 ? 3 : 2);
  const analysisCol = columnIndex("analysis", -1);
  const revocationCol = columnIndex(
    "revocation",
    analysisCol >= 0 ? analysisCol + 1 : (sourceCol >= 0 ? 4 : 3)
  );

  const rows = Array.from(tbody.querySelectorAll("tr"));
  const total = rows.length;
  const toolbar = document.createElement("div");
  toolbar.className = "rules-toolbar";
  toolbar.setAttribute("aria-label", "Filter detection rules");

  const hasVisibility = rows.some(function (row) { return Boolean(row.dataset.visibility); });
  const sourceOptions = [];
  const seenSources = new Set();
  rows.forEach(function (row) {
    const key = row.dataset.source;
    if (!key || seenSources.has(key)) return;
    seenSources.add(key);
    const label = sourceCol >= 0 && row.children[sourceCol]
      ? row.children[sourceCol].textContent.trim()
      : key;
    sourceOptions.push({ label: label, value: key });
  });
  sourceOptions.sort(function (a, b) {
    if (a.value === "builtin") return -1;
    if (b.value === "builtin") return 1;
    return a.label.localeCompare(b.label);
  });
  const hasMultipleSources = sourceOptions.length > 1;

  const filters = [];
  if (hasMultipleSources) {
    filters.push({
      key: "source",
      name: "Source",
      options: sourceOptions,
      matches: function (row, val) { return (row.dataset.source || "") === val; },
    });
  }
  filters.push(
    {
      key: "confidence",
      name: "Confidence",
      options: [
        { label: "High", value: "High" },
        { label: "Medium", value: "Medium" },
        { label: "Low", value: "Low" },
      ],
      matches: function (row, val) {
        return row.children[confidenceCol] && row.children[confidenceCol].textContent.trim() === val;
      },
    },
    {
      key: "validation",
      name: "Live validation",
      options: [
        { label: "Yes", value: "Yes" },
        { label: "None", value: "None" },
      ],
      matches: function (row, val) {
        return row.children[validationCol] && row.children[validationCol].textContent.trim() === val;
      },
    }
  );
  if (analysisCol >= 0) {
    filters.push({
      key: "analysis",
      name: "Analysis",
      options: [
        { label: "Any (Analyzer or Access Map)", value: "any" },
        { label: "Betterleaks Analyzer", value: "analyzer" },
        { label: "Native Access Map", value: "access-map" },
        { label: "Analyzer + Access Map", value: "both" },
        { label: "None", value: "none" },
      ],
      matches: function (row, val) {
        const kind = (row.dataset.analysis || "").toLowerCase();
        if (val === "any") return kind !== "" && kind !== "none";
        if (val === "analyzer") return kind === "analyzer" || kind === "both";
        if (val === "access-map") return kind === "access-map" || kind === "both";
        return kind === val;
      },
    });
  }
  filters.push(
    {
      key: "revocation",
      name: "Direct revocation",
      options: [
        { label: "Yes", value: "Yes" },
        { label: "None", value: "None" },
      ],
      matches: function (row, val) {
        return row.children[revocationCol] && row.children[revocationCol].textContent.trim() === val;
      },
    }
  );
  if (hasVisibility) {
    filters.push({
      key: "visibility",
      name: "Visibility",
      options: [
        { label: "Visible detectors", value: "visible" },
        { label: "Hidden helpers", value: "helper" },
      ],
      matches: function (row, val) { return (row.dataset.visibility || "") === val; },
    });
  }

  const params = new URLSearchParams(window.location.search);
  filters.forEach(function (filter) {
    const label = document.createElement("label");
    label.textContent = filter.name;
    const select = document.createElement("select");
    select.name = filter.key;
    select.add(new Option("All", ""));
    filter.options.forEach(function (opt) { select.add(new Option(opt.label, opt.value)); });
    select.value = params.get(filter.key) || "";
    if (select.selectedIndex < 0) select.value = "";
    filter.select = select;
    select.addEventListener("change", applyFilter);
    label.appendChild(select);
    toolbar.appendChild(label);
  });
  const reset = document.createElement("button");
  reset.type = "button";
  reset.textContent = "Clear filters";
  reset.addEventListener("click", function () {
    if (input) input.value = "";
    filters.forEach(function (filter) { filter.select.value = ""; });
    applyFilter();
  });
  toolbar.appendChild(reset);
  if (input) {
    input.setAttribute("aria-label", "Search detection rules");
    input.placeholder = hasMultipleSources
      ? "Search by provider or rule ID (e.g. github, aws, stripe, fireworks)…"
      : "Search by provider or rule ID (e.g. github, aws, stripe)…";
    input.value = params.get("rule-query") || "";
    input.insertAdjacentElement("afterend", toolbar);
  } else {
    table.before(toolbar);
  }
  if (countEl) {
    countEl.setAttribute("role", "status");
    countEl.setAttribute("aria-live", "polite");
  }
  const empty = document.createElement("p");
  empty.className = "rules-empty";
  empty.textContent = "No matching rules. Try a different provider or clear your filters.";
  empty.hidden = true;
  table.after(empty);

  function updateCount(visible, builtinCount, customCount, validated, analyzed, revocable) {
    if (countEl) {
      const split = hasMultipleSources
        ? " (" + builtinCount + " built-in · " + customCount + " custom)"
        : "";
      const analysisPart = analysisCol >= 0 ? " · " + analyzed + " with analysis" : "";
      countEl.textContent =
        "Showing " + visible + " of " + total + " rules" + split + " · " +
        validated + " with live validation" + analysisPart + " · " +
        revocable + " with direct revocation";
    }
  }

  function applyFilter() {
    const query = input ? input.value.toLowerCase().trim() : "";
    let visible = 0;
    let builtinCount = 0;
    let customCount = 0;
    let validated = 0;
    let analyzed = 0;
    let revocable = 0;
    rows.forEach(function (row) {
      const text = row.textContent.toLowerCase();
      const match = (!query || text.includes(query)) && filters.every(function (filter) {
        return !filter.select.value || filter.matches(row, filter.select.value);
      });
      row.hidden = !match;
      if (match) {
        visible++;
        if (row.dataset.source === "builtin") builtinCount++;
        else if (row.dataset.source) customCount++;
        if (row.children[validationCol] && row.children[validationCol].textContent.trim() === "Yes") validated++;
        if (analysisCol >= 0 && row.children[analysisCol] && row.children[analysisCol].textContent.trim() !== "None") analyzed++;
        if (row.children[revocationCol] && row.children[revocationCol].textContent.trim() === "Yes") revocable++;
      }
    });
    empty.hidden = visible !== 0;
    table.hidden = visible === 0;
    updateCount(visible, builtinCount, customCount, validated, analyzed, revocable);
    const url = new URL(window.location.href);
    if (query) url.searchParams.set("rule-query", query);
    else url.searchParams.delete("rule-query");
    filters.forEach(function (filter) {
      if (filter.select.value) url.searchParams.set(filter.key, filter.select.value);
      else url.searchParams.delete(filter.key);
    });
    window.history.replaceState(window.history.state, "", url);
  }

  if (input) {
    let debounceTimer;
    input.addEventListener("input", function () {
      clearTimeout(debounceTimer);
      debounceTimer = setTimeout(applyFilter, 80);
    });
  }

  // --- Sortable columns ---
  const confidenceOrder = { "high": 3, "medium": 2, "low": 1 };
  const analysisOrder = { "analyzer + access map": 3, "access map": 2, "analyzer": 1, "none": 0 };
  let sortState = { index: -1, dir: 1 };

  function cellKey(row, index) {
    const cell = row.children[index];
    if (!cell) return "";
    return cell.textContent.trim().toLowerCase();
  }

  function compare(a, b, index) {
    const av = cellKey(a, index);
    const bv = cellKey(b, index);
    const header = headers[index] ? headers[index].textContent.trim().toLowerCase() : "";
    // Confidence column — ordered by severity
    if (header === "confidence") {
      return (confidenceOrder[av] || 0) - (confidenceOrder[bv] || 0);
    }
    if (header === "analysis") {
      const aRank = analysisOrder[av] || 0;
      const bRank = analysisOrder[bv] || 0;
      if (aRank !== bRank) return bRank - aRank;
    }
    // Capability columns — supported rules first.
    if (header === "validation" || header === "revocation") {
      const aYes = av === "yes" ? 1 : 0;
      const bYes = bv === "yes" ? 1 : 0;
      if (aYes !== bYes) return bYes - aYes;
    }
    return av.localeCompare(bv, undefined, { numeric: true, sensitivity: "base" });
  }

  function sortBy(index) {
    if (sortState.index === index) {
      sortState.dir = -sortState.dir;
    } else {
      sortState.index = index;
      sortState.dir = 1;
    }
    const dir = sortState.dir;
    const sorted = rows.slice().sort(function (a, b) {
      return dir * compare(a, b, index);
    });
    const frag = document.createDocumentFragment();
    sorted.forEach(function (row) { frag.appendChild(row); });
    tbody.appendChild(frag);

    headers.forEach(function (h, i) {
      h.classList.remove("is-sorted-asc", "is-sorted-desc");
      h.setAttribute("aria-sort", i === index ? (dir === 1 ? "ascending" : "descending") : "none");
      if (i === index) {
        h.classList.add(dir === 1 ? "is-sorted-asc" : "is-sorted-desc");
      }
    });
  }

  headers.forEach(function (th, i) {
    th.classList.add("is-sortable");
    th.setAttribute("aria-sort", "none");
    th.setAttribute("tabindex", "0");
    th.addEventListener("click", function () { sortBy(i); });
    th.addEventListener("keydown", function (e) {
      if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        sortBy(i);
      }
    });
  });

  applyFilter();
}

if (typeof document$ !== "undefined" && document$.subscribe) {
  document$.subscribe(initRulesFilter);
} else if (document.readyState === "loading") {
  document.addEventListener("DOMContentLoaded", initRulesFilter);
} else {
  initRulesFilter();
}
