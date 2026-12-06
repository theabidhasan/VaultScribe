"""
analysis_engine.py
-------------------
Pure-Python data analysis for the Analysis tab in Data Vault Converter.
Deliberately has NO tkinter, NO MongoDB, and NO crypto imports — it only
ever operates on already-decrypted Python dicts that the caller (in
data_vault_converter.py) hands it. That keeps this module trivially
unit-testable without a display, and keeps the "what did we do with
your decrypted data" surface area small and auditable in one place.

What this does
---------------
Given decrypted records (one flat Python dict per record, tagged with
which collection they came from), this module:

  1. Flattens nested dict/list structures into dotted field paths
     (e.g. "address.city", "history[0].amount").
  2. Classifies each field as numeric / date / categorical / text,
     based on how the field's own values actually look — never by
     field name.
  3. Computes summary stats per field: counts, min/max/mean/median for
     numeric fields, earliest/latest for date fields, top values for
     categorical fields.
  4. Offers a simple linear-trend projection for numeric fields against
     a date or numeric x-axis. This is explicitly NOT a machine-learning
     model — it's least-squares linear extrapolation, nothing more, and
     every place it's shown in the UI should say so plainly. It answers
     "if the existing trend continues in a straight line, where does it
     go" — nothing about it should be presented as a forecast with any
     real confidence behind it.

What this does NOT do
-----------------------
- It never decides which collections or records to look at — that's
  entirely the caller's job, gated by the same per-collection password
  unlock the rest of the app already requires.
- It never writes anything back to MongoDB or to disk.
- It never tries to be clever about field NAMES ("this looks like a
  salary field so treat it specially") — only about what the VALUES in
  a field actually look like. Names differ by institution/dataset;
  values are what's actually there.
"""

import statistics
from collections import Counter
from datetime import datetime, date

# Conservative, explicit date formats, tried in order. A value that
# doesn't match one of these exactly is NOT treated as a date — silently
# guessing (e.g. via a fuzzy parser) risks misreading an ambiguous date
# like "03/04/2024" and quietly corrupting a chart's x-axis with no
# visible error.
_DATE_FORMATS = [
    "%Y-%m-%d",
    "%Y-%m-%dT%H:%M:%S",
    "%Y-%m-%dT%H:%M:%S.%f",
    "%Y-%m-%dT%H:%M:%SZ",
    "%Y/%m/%d",
    "%m/%d/%Y",
    "%d/%m/%Y",
    "%B %d, %Y",
    "%b %d, %Y",
]

# A field needs at least this fraction of its non-null values to parse
# as numeric (or date) before being classified that way. Below this,
# it falls through to categorical/text instead of being force-fit.
_NUMERIC_DATE_THRESHOLD = 0.9

# For categorical detection: the field must not be "mostly unique"
# (distinct / n above this ratio disqualifies it as categorical even
# if a couple of values happen to repeat).
_CATEGORICAL_MAX_DISTINCT_RATIO = 0.7


def try_parse_date(value):
    """Returns a datetime if value looks like a date in one of the
    accepted formats, else None. Never raises."""
    if isinstance(value, datetime):
        return value
    if isinstance(value, date):
        return datetime(value.year, value.month, value.day)
    if not isinstance(value, str):
        return None
    v = value.strip()
    if not v:
        return None
    for fmt in _DATE_FORMATS:
        try:
            return datetime.strptime(v, fmt)
        except ValueError:
            continue
    return None


def try_parse_number(value):
    """Returns a float if value is numeric (or a numeric-looking
    string), else None. bool is deliberately excluded even though
    Python treats it as an int subclass — a True/False field should
    never silently become 1.0/0.0 in a numeric chart."""
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        v = value.strip()
        if not v:
            return None
        try:
            return float(v)
        except ValueError:
            return None
    return None


def flatten_record(obj, prefix=""):
    """Yields (dotted_field_path, value) for every leaf value in a
    nested dict/list structure. A list of scalars is kept as ONE field
    (the list itself, for display as e.g. a joined string) rather than
    exploded per-index, since scalar lists are usually tags/labels, not
    a sequence of independently meaningful fields. A list containing
    any dict or list is exploded per-index instead, since those usually
    represent repeated sub-records (e.g. an "history" array) where each
    index's fields are meaningfully distinct."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            path = f"{prefix}.{k}" if prefix else str(k)
            yield from flatten_record(v, path)
    elif isinstance(obj, list):
        if obj and all(not isinstance(x, (dict, list)) for x in obj):
            yield (prefix, obj)
        elif not obj:
            return  # empty list contributes no leaf
        else:
            for i, item in enumerate(obj):
                yield from flatten_record(item, f"{prefix}[{i}]")
    else:
        yield (prefix, obj)


def classify_field(values):
    """Given all observed values for one field across records (None for
    records where the field was absent — callers pass a list already
    padded to the full record count), decides whether the field is
    best treated as 'numeric' | 'date' | 'categorical' | 'text'.

    The classification is entirely value-driven — it never looks at
    the field's name."""
    non_null = [v for v in values if v is not None and v != ""]
    if not non_null:
        return "text"

    numeric_count = sum(1 for v in non_null if try_parse_number(v) is not None)
    if numeric_count / len(non_null) >= _NUMERIC_DATE_THRESHOLD:
        return "numeric"

    date_count = sum(1 for v in non_null if try_parse_date(v) is not None)
    if date_count / len(non_null) >= _NUMERIC_DATE_THRESHOLD:
        return "date"

    # Categorical: at least one value must genuinely repeat (a field
    # where every value is unique is never categorical, regardless of
    # sample size — this matters for small N, e.g. ["food","food","rent"]
    # is clearly categorical despite a 2/3 unique ratio), and the field
    # overall must not be mostly-unique.
    counts = Counter(str(v) for v in non_null)
    n = len(non_null)
    distinct = len(counts)
    if distinct < n and max(counts.values()) >= 2 and (distinct / n) <= _CATEGORICAL_MAX_DISTINCT_RATIO:
        return "categorical"

    return "text"


def aggregate_records(records_by_collection, max_fields=200, include_raw_values=False):
    """records_by_collection: {collection_name: [record_dict, ...]}
    where each record_dict is an already-decrypted, already-json.loads'd
    Python object (expected to be a dict; non-dict entries are counted
    toward total_records but contribute no fields, so a malformed
    record can't crash the whole aggregation).

    include_raw_values: if True, each field's entry also gets a
    'raw_values' key — the same index-aligned list (one entry per
    record, None where the field was absent) that the stats above were
    computed from. Off by default since it roughly doubles memory use
    for large record sets and most callers only need the computed
    stats; turn it on when a caller needs the actual values themselves
    (e.g. correlate_all_numeric_fields or find_outliers_iqr, both of
    which need real per-record values, not just summary stats).

    Returns:
    {
      'total_records': int,
      'per_collection_counts': {name: count},
      'fields': {
          field_path: {
              'type': 'numeric'|'date'|'categorical'|'text',
              'count': int,      # non-null observations
              'missing': int,    # records where field was absent
              'raw_values': [...],  # only present if include_raw_values=True
              ...type-specific stats (see classify_field's caller below)...
          }
      },
      'truncated': bool,  # True if the record set had more distinct
                           # fields than max_fields and some were
                           # dropped, so the UI can say so rather than
                           # silently showing a partial picture
    }
    """
    per_collection_counts = {k: len(v) for k, v in records_by_collection.items()}
    total_records = sum(per_collection_counts.values())

    all_records_flat = []
    field_paths_seen = set()
    for records in records_by_collection.values():
        for rec in records:
            if not isinstance(rec, dict):
                all_records_flat.append({})
                continue
            flat = dict(flatten_record(rec))
            all_records_flat.append(flat)
            field_paths_seen |= set(flat.keys())

    truncated = False
    ordered_paths = sorted(field_paths_seen)
    if len(ordered_paths) > max_fields:
        truncated = True
        ordered_paths = ordered_paths[:max_fields]

    fields = {}
    for path in ordered_paths:
        vals = []
        missing = 0
        for flat in all_records_flat:
            if path in flat:
                vals.append(flat[path])
            else:
                missing += 1
                vals.append(None)  # keep vals index-aligned to records even when absent
        ftype = classify_field(vals)
        non_null = [v for v in vals if v is not None and v != ""]
        entry = {"type": ftype, "count": len(non_null), "missing": missing}
        if include_raw_values:
            entry["raw_values"] = vals

        if ftype == "numeric":
            nums = [n for n in (try_parse_number(v) for v in non_null) if n is not None]
            if nums:
                entry["min"] = min(nums)
                entry["max"] = max(nums)
                entry["mean"] = statistics.mean(nums)
                entry["median"] = statistics.median(nums)
                if len(nums) >= 2:
                    entry["stdev"] = statistics.stdev(nums)
        elif ftype == "date":
            dates = [d for d in (try_parse_date(v) for v in non_null) if d is not None]
            if dates:
                entry["earliest"] = min(dates)
                entry["latest"] = max(dates)
        elif ftype == "categorical":
            counts = Counter(str(v) for v in non_null)
            entry["top_values"] = counts.most_common(10)
            entry["distinct_count"] = len(counts)

        fields[path] = entry

    return {
        "total_records": total_records,
        "per_collection_counts": per_collection_counts,
        "fields": fields,
        "truncated": truncated,
    }


def linear_projection(x_values, y_values, steps_ahead=3):
    """Simple least-squares linear fit over paired (x, y) values, then
    extrapolates steps_ahead points beyond the last x. Pairs with a
    None on either side are dropped. Returns (slope, intercept,
    r_squared, projected_points) where projected_points is a list of
    (x, y) tuples, or None if there isn't enough data (fewer than 2
    points with at least 2 distinct x values) to fit a meaningful line.

    This is intentionally simple linear extrapolation — a basic
    projection of "if the existing trend continues in a straight
    line," not a forecasting model. Every caller displaying this
    should label it as such rather than as a prediction with any
    inherent confidence or accuracy guarantee.

    r_squared (0.0-1.0) is included specifically so the projection is
    never shown without an honest measure of how well the line
    actually fits the real data it was drawn from — a high slope on a
    scattered, poorly-fitting line is easy to over-read as a strong
    trend if nothing on screen says otherwise. r_squared is the
    standard coefficient of determination, not a confidence score or
    anything ML-derived."""
    pairs = [(x, y) for x, y in zip(x_values, y_values) if x is not None and y is not None]
    if len(pairs) < 2:
        return None
    xs = [p[0] for p in pairs]
    ys = [p[1] for p in pairs]
    if len(set(xs)) < 2:
        return None

    n = len(pairs)
    mean_x = sum(xs) / n
    mean_y = sum(ys) / n
    numerator = sum((x - mean_x) * (y - mean_y) for x, y in pairs)
    denominator = sum((x - mean_x) ** 2 for x in xs)
    if denominator == 0:
        return None
    slope = numerator / denominator
    intercept = mean_y - slope * mean_x

    # R² = 1 - (residual sum of squares / total sum of squares).
    ss_res = sum((y - (slope * x + intercept)) ** 2 for x, y in pairs)
    ss_tot = sum((y - mean_y) ** 2 for y in ys)
    r_squared = 1.0 - (ss_res / ss_tot) if ss_tot > 0 else 1.0  # a perfectly flat y with a flat fit is a perfect fit

    max_x = max(xs)
    sorted_xs = sorted(set(xs))
    gaps = [b - a for a, b in zip(sorted_xs, sorted_xs[1:])]
    step = statistics.median(gaps) if gaps else 1

    projected = []
    for i in range(1, steps_ahead + 1):
        px = max_x + step * i
        py = slope * px + intercept
        projected.append((px, py))

    return slope, intercept, r_squared, projected


def date_to_ordinal_days(dt):
    """Converts a datetime to an integer day count usable as a
    linear_projection x-axis. Uses datetime.toordinal() (proleptic
    Gregorian ordinal, day 1 = 0001-01-01) — the specific epoch doesn't
    matter for a linear fit, only that it's a consistent, monotonic
    numeric scale."""
    return dt.toordinal()


def pearson_correlation(x_values, y_values):
    """Standard Pearson correlation coefficient (r) between two
    numeric fields, ranging -1.0 (perfect inverse) to 1.0 (perfect
    direct), 0.0 meaning no linear relationship. Pairs with a None on
    either side are dropped (pairwise, not listwise — this field pair
    is compared only where BOTH have a value in the same record).

    Returns None if there are fewer than 2 usable pairs, or if either
    field is constant across all paired records (zero variance makes
    correlation undefined, not zero — reporting 0.0 in that case would
    misleadingly read as 'no relationship' when the real answer is
    'not computable').

    This is a standard, well-understood statistic — not a machine-
    learning output, and correlation is explicitly NOT causation:
    every caller displaying this should make that plain rather than
    implying one field influences the other."""
    pairs = [(x, y) for x, y in zip(x_values, y_values) if x is not None and y is not None]
    if len(pairs) < 2:
        return None
    xs = [p[0] for p in pairs]
    ys = [p[1] for p in pairs]

    n = len(pairs)
    mean_x = sum(xs) / n
    mean_y = sum(ys) / n

    numerator = sum((x - mean_x) * (y - mean_y) for x, y in pairs)
    ss_x = sum((x - mean_x) ** 2 for x in xs)
    ss_y = sum((y - mean_y) ** 2 for y in ys)

    if ss_x == 0 or ss_y == 0:
        return None  # one field is constant across the paired records — correlation is undefined, not 0

    denominator = (ss_x * ss_y) ** 0.5
    r = numerator / denominator
    # Guard against a tiny float overshoot past ±1.0 from accumulated
    # rounding error on large datasets — mathematically r is bounded to
    # [-1, 1], so anything outside that is a float artifact, not signal.
    return max(-1.0, min(1.0, r))


def correlate_all_numeric_fields(field_values_by_path):
    """field_values_by_path: {field_path: [value_or_None, ...]} — all
    lists must be the same length and index-aligned to the same
    records (i.e. field_values_by_path[a][i] and
    field_values_by_path[b][i] come from the same record). Values are
    passed through try_parse_number internally, so raw (possibly
    string) values are fine.

    Returns a list of (field_a, field_b, r) tuples for every pair of
    DISTINCT fields where a correlation was computable, sorted by
    |r| descending (strongest relationships — positive or negative —
    first). Only pairs with |r| computable are included; pairs that
    returned None from pearson_correlation (insufficient data or a
    constant field) are silently omitted rather than shown as 0.0,
    since 0.0 would misleadingly read as 'confirmed no relationship'
    rather than 'not enough data to say.'

    Deliberately does NOT filter by a minimum |r| threshold — that's a
    presentation choice (how many to SHOW), not something this
    function should decide; callers can slice the sorted list however
    they want."""
    paths = sorted(field_values_by_path.keys())
    parsed_cache = {
        p: [try_parse_number(v) for v in field_values_by_path[p]]
        for p in paths
    }

    results = []
    for i, a in enumerate(paths):
        for b in paths[i + 1:]:
            r = pearson_correlation(parsed_cache[a], parsed_cache[b])
            if r is not None:
                results.append((a, b, r))

    results.sort(key=lambda item: abs(item[2]), reverse=True)
    return results


def find_outliers_iqr(values, field_path=None):
    """Interquartile-range outlier detection on a list of raw values
    (numeric or numeric-looking strings — passed through
    try_parse_number internally; non-numeric/None entries are ignored).

    Standard, transparent method: Q1/Q3 are the 25th/75th percentiles,
    IQR = Q3 - Q1, and any value below Q1 - 1.5*IQR or above
    Q3 + 1.5*IQR is flagged. This is a well-known, explainable
    statistical convention (not a tuned/learned threshold, not an
    anomaly 'score') — 1.5x IQR is the standard multiplier used in
    box-plot outlier fencing.

    Returns a dict: {
        'q1': float, 'q3': float, 'iqr': float,
        'lower_fence': float, 'upper_fence': float,
        'outliers': [(index_in_input, value), ...],  # original list positions
        'outlier_count': int, 'total_count': int,
    }
    or None if fewer than 4 numeric values are available (IQR isn't
    meaningful on a very small sample — with under 4 points, quartiles
    are barely distinguishable from the min/max themselves).

    field_path is accepted purely for the caller's own bookkeeping
    (e.g. to label results when checking many fields) — it plays no
    role in the computation."""
    numeric_indexed = [
        (i, try_parse_number(v)) for i, v in enumerate(values)
    ]
    numeric_indexed = [(i, n) for i, n in numeric_indexed if n is not None]
    if len(numeric_indexed) < 4:
        return None

    nums_only = sorted(n for _, n in numeric_indexed)
    q1 = statistics.quantiles(nums_only, n=4)[0]
    q3 = statistics.quantiles(nums_only, n=4)[2]
    iqr = q3 - q1
    lower_fence = q1 - 1.5 * iqr
    upper_fence = q3 + 1.5 * iqr

    outliers = [(i, n) for i, n in numeric_indexed if n < lower_fence or n > upper_fence]

    return {
        "field_path": field_path,
        "q1": q1, "q3": q3, "iqr": iqr,
        "lower_fence": lower_fence, "upper_fence": upper_fence,
        "outliers": outliers,
        "outlier_count": len(outliers),
        "total_count": len(numeric_indexed),
    }


# =====================================================================
# RECORD RELATIONSHIP GRAPH — genuine graph theory: an inverted index
# over shared field values, then connected-component clustering via
# union-find. Not similarity scoring, not embeddings, not anything
# ML-flavored — an edge exists between two records if and only if they
# share an EXACT value in at least one field (any field: JSON-typed or
# plain text, matched as a normalized string either way, per the
# caller's request that "all data in json format and text" both count).
# =====================================================================

# A value shared by more than this fraction of records is treated as
# too common to be a meaningful connection (e.g. "category": "rent"
# shared by hundreds of records would otherwise create one enormous,
# near-meaningless clique swallowing the whole graph). Tunable by
# callers via the max_value_frequency parameter below; this is just
# the default.
#
# This ratio is deliberately NOT applied until there are enough
# records for "a fraction of the total" to mean anything close to
# "common" — on a small record set, 2 records sharing a value is
# already >50% of 3 records, which is exactly the meaningful case
# this graph exists to find, not noise to exclude. Below
# _MIN_RECORDS_FOR_FREQUENCY_FILTER, the absolute floor
# (_MIN_SHARERS_TO_CONNECT) is the only filter that applies.
_DEFAULT_MAX_VALUE_FREQUENCY = 0.5
_MIN_RECORDS_FOR_FREQUENCY_FILTER = 20

# Independent of the frequency ratio above: a value shared by fewer
# than this many records literally cannot connect anything (a value
# only ONE record has connects that record to nothing), so it's
# skipped outright regardless of what fraction that represents.
_MIN_SHARERS_TO_CONNECT = 2


def _normalize_value_for_matching(value):
    """Turns a leaf value (JSON-typed OR plain text — both are handled
    identically here, matched as normalized strings) into a comparable
    string for the inverted index, or None if it shouldn't be indexed
    at all (empty, None, or a bare boolean — "true"/"false" appearing
    in many unrelated records is exactly the kind of near-universal
    value that would create meaningless connections). Numbers and
    strings are both lowercased/stripped so "Rent" and "rent" (or
    ` 100 ` and "100") are treated as the same value; a raw Python
    float like 100.0 is normalized the same way its string form "100"
    would be, so numeric fields match consistently regardless of which
    representation a given record happened to use."""
    if value is None:
        return None
    if isinstance(value, bool):
        return None  # true/false alone is not a meaningful shared identifier
    if isinstance(value, (int, float)):
        # Normalize 100 and 100.0 to the same key; avoid "100.0" vs "100"
        # silently failing to match due to representation differences.
        if isinstance(value, float) and value.is_integer():
            return str(int(value))
        return str(value)
    if isinstance(value, str):
        v = value.strip().lower()
        return v if v else None
    return None  # lists/dicts as leaf values shouldn't happen post-flatten; skip defensively


class _UnionFind:
    """Minimal, standard disjoint-set (union-find) with path compression
    and union-by-rank — the standard, well-understood data structure
    for connected-component clustering, not a bespoke or approximate
    method. O(n α(n)) overall, effectively linear."""

    def __init__(self, n):
        self.parent = list(range(n))
        self.rank = [0] * n

    def find(self, x):
        root = x
        while self.parent[root] != root:
            root = self.parent[root]
        while self.parent[x] != root:  # path compression
            self.parent[x], x = root, self.parent[x]
        return root

    def union(self, a, b):
        ra, rb = self.find(a), self.find(b)
        if ra == rb:
            return
        if self.rank[ra] < self.rank[rb]:
            ra, rb = rb, ra
        self.parent[rb] = ra
        if self.rank[ra] == self.rank[rb]:
            self.rank[ra] += 1


def build_record_relationship_graph(records, max_value_frequency=_DEFAULT_MAX_VALUE_FREQUENCY):
    """records: a flat list of already-decrypted record dicts (mixing
    collections is fine — the caller decides what to pass in; this
    function doesn't care which collection a record came from). Each
    record is flattened internally the same way aggregate_records does,
    so nested json.loads'd structures ("address.city", plain text
    fields, everything) are all eligible to connect records — matching
    the request that ALL data, json-typed or plain text, should count.

    An edge exists between record i and record j if they share an
    identical (normalized) value in ANY field — not necessarily the
    SAME field name, since e.g. one record's "email" and another's
    "contact_email" holding the same address is still a real
    connection a field-name-based approach would miss.

    Values shared by more than max_value_frequency of all records are
    excluded as too common to be meaningful (default: values present
    in over half the records connect nothing) — but only once there
    are at least _MIN_RECORDS_FOR_FREQUENCY_FILTER records total,
    since on a small record set even a single real pairing can exceed
    50% without being noise. Values shared by only one record trivially
    connect nothing regardless of this threshold.

    Returns:
    {
      'node_count': int,               # == len(records)
      'edge_count': int,               # total pairwise connections found
      'clusters': [                    # connected components, size >= 2 only
          {
              'record_indices': [int, ...],   # indices into the input `records` list
              'size': int,
              'shared_values': [               # which (normalized) values, and
                  {'value': str, 'field_paths': [str, ...],  # which field(s) held it
                   'record_indices': [int, ...]},            # which records in THIS cluster share it
                  ...
              ],
          },
          ...
      ],   # sorted by size descending
      'isolated_count': int,           # records with zero connections to anything
    }

    Records that aren't dicts are treated as having no fields (they
    contribute a node but can never connect to anything), matching
    aggregate_records' own handling of malformed entries — one bad
    record can't crash the whole graph build."""
    n = len(records)
    if n == 0:
        return {"node_count": 0, "edge_count": 0, "clusters": [], "isolated_count": 0}

    # Build the inverted index: normalized_value -> {record_index -> [field_paths]}
    value_index = {}
    for i, rec in enumerate(records):
        if not isinstance(rec, dict):
            continue
        flat = dict(flatten_record(rec))
        for path, raw_value in flat.items():
            norm = _normalize_value_for_matching(raw_value)
            if norm is None:
                continue
            bucket = value_index.setdefault(norm, {})
            bucket.setdefault(i, []).append(path)

    uf = _UnionFind(n)
    edge_count = 0
    # value -> {record_index: [field_paths]}, filtered to the values that
    # actually qualify as meaningful connectors, kept for the shared_values
    # reporting below rather than recomputed a second time.
    qualifying_values = {}

    for value, record_map in value_index.items():
        sharers = list(record_map.keys())
        if len(sharers) < _MIN_SHARERS_TO_CONNECT:
            continue
        # The frequency ratio only applies once there are enough total
        # records for "a fraction of the total" to be a meaningful read
        # of commonness — see _MIN_RECORDS_FOR_FREQUENCY_FILTER above.
        if n >= _MIN_RECORDS_FOR_FREQUENCY_FILTER and len(sharers) / n > max_value_frequency:
            continue  # too common to be a meaningful signal
        qualifying_values[value] = record_map
        # Union every pair of records that share this value. This is a
        # clique among `sharers` for THIS value, which is the correct
        # graph-theoretic meaning of "these records are all connected
        # via this one shared value" — union-find collapses it to O(k)
        # unions rather than needing to track every individual edge.
        first = sharers[0]
        for other in sharers[1:]:
            uf.union(first, other)
        edge_count += len(sharers) * (len(sharers) - 1) // 2  # C(k, 2) pairwise connections

    # Group nodes by their connected-component root.
    components = {}
    for i in range(n):
        root = uf.find(i)
        components.setdefault(root, []).append(i)

    clusters = []
    isolated_count = 0
    for root, indices in components.items():
        if len(indices) < 2:
            isolated_count += len(indices)
            continue
        index_set = set(indices)
        shared_values = []
        for value, record_map in qualifying_values.items():
            in_this_cluster = sorted(set(record_map.keys()) & index_set)
            if len(in_this_cluster) >= 2:
                field_paths = sorted({p for i in in_this_cluster for p in record_map[i]})
                shared_values.append({
                    "value": value,
                    "field_paths": field_paths,
                    "record_indices": in_this_cluster,
                })
        shared_values.sort(key=lambda sv: len(sv["record_indices"]), reverse=True)
        clusters.append({
            "record_indices": sorted(indices),
            "size": len(indices),
            "shared_values": shared_values,
        })

    clusters.sort(key=lambda c: c["size"], reverse=True)

    return {
        "node_count": n,
        "edge_count": edge_count,
        "clusters": clusters,
        "isolated_count": isolated_count,
    }


# =====================================================================
# COLLECTION ONTOLOGY / SCHEMA CHECKING — informational only.
#
# HONESTY CONSTRAINT, worth stating plainly: this module's author does
# not have real domain expertise across all 31 collection categories
# the app offers (financial data, HR data, satellite imagery,
# manufacturing metrics, border data, and so on — see
# COLLECTION_CATEGORIES in data_vault_converter.py). Rather than invent
# plausible-sounding schemas for categories with no real basis for
# them — which would let this feature falsely claim data is "missing"
# something that was never actually a defensible expectation — only a
# small number of categories with genuinely obvious, low-risk minimal
# schemas get one. Every other category is checked WITHOUT a schema:
# it reports observed field structure and type consistency only, and
# says plainly that no schema is defined for it, rather than guessing.
#
# This is deliberately informational, not prescriptive: nothing here
# blocks a save, edits a record, or is presented as "your data is
# wrong." It surfaces "here's what a minimal <category> record
# typically has, and here's how your actual records compare" — the
# user decides what that means for their own data.
# =====================================================================

# collection_name -> [{'field': 'dotted.path', 'expected_type': str,
#                       'note': str}, ...]
# expected_type is one of the same 'numeric'/'date'/'categorical'/
# 'text' labels classify_field already produces, so checking is just
# comparing this to a field's OBSERVED classification — no separate
# type system to keep in sync.
#
# Only collections with a genuinely obvious, defensible minimal shape
# are listed. Anything not a key here is intentionally unscheme'd.
COLLECTION_SCHEMAS = {
    "financial_data": [
        {"field": "amount", "expected_type": "numeric",
         "note": "a monetary amount is close to definitional for financial data"},
        {"field": "date", "expected_type": "date",
         "note": "financial records are near-universally dated"},
    ],
    "financial_transactions": [
        {"field": "amount", "expected_type": "numeric",
         "note": "a transaction without an amount isn't really a transaction record"},
        {"field": "date", "expected_type": "date",
         "note": "transactions are near-universally dated/timestamped"},
    ],
    "hr_personnel_data": [
        {"field": "name", "expected_type": "text",
         "note": "personnel records are about a specific person"},
    ],
}


def check_collection_schema(collection_name, aggregated_fields):
    """collection_name: the Mongo collection name (e.g. 'financial_data'
    — matches the second element of COLLECTION_CATEGORIES tuples).
    aggregated_fields: the 'fields' dict from aggregate_records's
    result (field_path -> {'type': ..., 'count': ..., 'missing': ...}).

    Returns:
    {
      'has_schema': bool,
      'checks': [
          {'field': str, 'expected_type': str, 'note': str,
           'status': 'present_matching' | 'present_type_mismatch' | 'absent',
           'observed_type': str or None,   # None if the field is absent entirely
           'present_count': int, 'missing_count': int}
          ...
      ],
    }

    If has_schema is False, checks is always []  — the caller should
    show "no schema defined for this category" rather than an empty
    list of passed checks, since those mean very different things.

    This never raises on a field simply not being in
    aggregated_fields — that's the normal, expected "absent" case for
    an optional or missing field, not an error condition."""
    schema = COLLECTION_SCHEMAS.get(collection_name)
    if not schema:
        return {"has_schema": False, "checks": []}

    checks = []
    for rule in schema:
        field_path = rule["field"]
        expected_type = rule["expected_type"]
        entry = aggregated_fields.get(field_path)
        if entry is None or entry.get("count", 0) == 0:
            checks.append({
                "field": field_path, "expected_type": expected_type, "note": rule["note"],
                "status": "absent", "observed_type": None,
                "present_count": 0, "missing_count": entry.get("missing", 0) if entry else None,
            })
            continue
        observed_type = entry.get("type")
        status = "present_matching" if observed_type == expected_type else "present_type_mismatch"
        checks.append({
            "field": field_path, "expected_type": expected_type, "note": rule["note"],
            "status": status, "observed_type": observed_type,
            "present_count": entry.get("count", 0), "missing_count": entry.get("missing", 0),
        })

    return {"has_schema": True, "checks": checks}
