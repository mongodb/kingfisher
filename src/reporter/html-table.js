<script>
(() => {
  const valueFor = (cell, type) => {
    const raw = (cell?.dataset.sortValue ?? cell?.textContent ?? "").trim();
    if (type === "number") {
      const value = Number(raw);
      return Number.isFinite(value) ? value : Number.NEGATIVE_INFINITY;
    }
    if (type === "date") {
      const value = Date.parse(raw);
      return Number.isFinite(value) ? value : Number.NEGATIVE_INFINITY;
    }
    return raw.toLocaleLowerCase();
  };

  const searchValueFor = (row) => {
    const attributes = Array.from(row.querySelectorAll("[href], [title]"))
      .flatMap((element) => [element.getAttribute("href"), element.getAttribute("title")])
      .filter(Boolean)
      .join(" ");
    return (row.textContent + " " + attributes).toLocaleLowerCase();
  };

  document.querySelectorAll("table.interactive-table").forEach((table) => {
    const body = table.tBodies[0];
    const emptyRow = body.querySelector("[data-table-empty]");
    const rows = Array.from(body.rows).filter((row) => row !== emptyRow);
    const label = table.dataset.tableLabel || "rows";
    const search = document.querySelector('[data-table-search="' + table.id + '"]');
    const filters = Array.from(
      document.querySelectorAll('[data-table-column-filter="' + table.id + '"]'),
    );
    const count = document.querySelector('[data-table-count="' + table.id + '"]');
    const reset = document.querySelector('[data-table-reset="' + table.id + '"]');

    rows.forEach((row, index) => {
      row.dataset.originalIndex = String(index);
    });

    let advancedFilters;
    let filterSummary;
    const refresh = () => {
      const query = (search?.value ?? "").trim().toLocaleLowerCase();
      let visible = 0;
      rows.forEach((row) => {
        const matchesSearch = !query || (row.dataset.searchValue ??= searchValueFor(row)).includes(query);
        const matchesColumns = filters.every((filter) => {
          if (!filter.value) return true;
          const cell = row.cells[Number(filter.dataset.column)];
          const actual = (cell?.dataset.filterValue ?? cell?.textContent ?? "").trim().toLocaleLowerCase();
          return actual === filter.value.toLocaleLowerCase();
        });
        row.hidden = !(matchesSearch && matchesColumns && (!advancedFilters || advancedFilters.matches(row)));
        if (!row.hidden) visible += 1;
      });
      emptyRow.hidden = visible !== 0;
      count.textContent =
        "Showing " + visible.toLocaleString() + " of " + rows.length.toLocaleString() + " " + label;
    };

    table.querySelectorAll("thead th[data-sort-type]").forEach((header, column) => {
      header.setAttribute("aria-sort", "none");
      header.querySelector("button")?.addEventListener("click", () => {
        const direction = header.getAttribute("aria-sort") === "ascending"
          ? "descending"
          : "ascending";
        table.querySelectorAll("thead th[aria-sort]").forEach((other) => {
          other.setAttribute("aria-sort", other === header ? direction : "none");
        });
        const type = header.dataset.sortType;
        rows.sort((left, right) => {
          const a = valueFor(left.cells[column], type);
          const b = valueFor(right.cells[column], type);
          let result = typeof a === "number"
            ? a - b
            : a.localeCompare(b, undefined, { numeric: true, sensitivity: "base" });
          if (result === 0) {
            result = Number(left.dataset.originalIndex) - Number(right.dataset.originalIndex);
          }
          return direction === "ascending" ? result : -result;
        });
        rows.forEach((row) => body.insertBefore(row, emptyRow));
        refresh();
      });
    });

    if (table.id === "detailed-findings-table") {
      const container = document.createElement("details");
      container.className = "finding-filter-builder";
      filterSummary = document.createElement("summary");
      container.append(filterSummary);
      const showFilterCount = () => {
        filterSummary.textContent = advancedFilters.size ? "More filters (" + advancedFilters.size + " applied)" : "More filters";
      };
      container.setAttribute("aria-label", "Finding filters");
      table.closest(".table-scroll").before(container);
      const fields = {};
      Array.from(table.tHead.rows[0].cells).slice(0, -1).forEach((header, index) => {
        const values = (row) => [row.cells[index]?.dataset.filterValue ?? row.cells[index]?.textContent?.trim()];
        fields[String(index)] = { label: header.textContent.trim(), values,
          options: () => [...new Set(rows.flatMap(values).filter(Boolean))].sort().slice(0, 200) };
      });
      const urlKey = "finding-filters";
      advancedFilters = createFindingFilters(container, fields, () => {
        showFilterCount();
        const url = new URL(window.location.href);
        if (!advancedFilters.size) url.searchParams.delete(urlKey);
        else url.searchParams.set(urlKey, advancedFilters.serialize());
        window.history.replaceState(window.history.state, "", url);
        refresh();
      }, () => {
        if (search) search.value = "";
        filters.forEach((filter) => { filter.value = ""; });
      });
      const restoreFilters = () => {
        advancedFilters.restore(new URLSearchParams(window.location.search).get(urlKey));
        showFilterCount();
        container.open = advancedFilters.size > 0;
      };
      restoreFilters();
      window.addEventListener("popstate", () => {
        restoreFilters();
        refresh();
      });
    }
    search?.addEventListener("input", refresh);
    filters.forEach((filter) => filter.addEventListener("change", refresh));
    reset?.addEventListener("click", () => {
      if (search) search.value = "";
      filters.forEach((filter) => { filter.value = ""; });
      if (advancedFilters) {
        advancedFilters.restore();
        filterSummary.textContent = "More filters";
        const url = new URL(window.location.href);
        url.searchParams.delete("finding-filters");
        window.history.replaceState(window.history.state, "", url);
      }
      refresh();
      search?.focus();
    });
    refresh();
  });

  window.addEventListener("beforeprint", () => {
    document.querySelectorAll("details.commands").forEach((details) => {
      details.dataset.wasOpen = details.open ? "true" : "false";
      details.open = true;
    });
  });
  window.addEventListener("afterprint", () => {
    document.querySelectorAll("details.commands").forEach((details) => {
      details.open = details.dataset.wasOpen === "true";
      delete details.dataset.wasOpen;
    });
  });
})();
</script>