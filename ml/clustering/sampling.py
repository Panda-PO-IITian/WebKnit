"""Deterministic registrable-domain-aware sampling for unsupervised research & plots.

Ensures that mega-domains hosting thousands of URLs never dominate PCA scatter
plots, K-Means centroids, or DBSCAN density neighborhoods. Never uses class
labels when selecting unsupervised samples.
"""

from __future__ import annotations

from typing import Any

import numpy as np
import pandas as pd


def sample_domain_aware_indices(
    registrable_domains: pd.Series | np.ndarray,
    target_rows: int,
    max_per_domain: int = 1,
    seed: int = 42,
) -> tuple[np.ndarray, dict[str, Any]]:
    """Select up to ``target_rows`` positional indices with at most ``max_per_domain`` rows per domain.

    Algorithm (strictly unsupervised — zero label usage):
        1. Assign each row a deterministic pseudo-random rank using ``seed``.
        2. Keep at most ``max_per_domain`` randomly selected rows per unique
           ``registrable_domain``.
        3. Deterministically shuffle the capped pool and take the first
           ``min(target_rows, pool_size)`` rows, then return sorted indices for
           cache-friendly NumPy slicing.
    """
    if target_rows <= 0:
        raise ValueError("target_rows must be positive")
    if max_per_domain <= 0:
        raise ValueError("max_per_domain must be positive")

    doms = np.asarray(registrable_domains, dtype=object)
    n_total = len(doms)
    if n_total == 0:
        return np.array([], dtype=np.int64), {
            "total_available_rows": 0,
            "total_available_domains": 0,
            "target_rows": int(target_rows),
            "max_per_domain": int(max_per_domain),
            "seed": int(seed),
            "actual_rows_selected": 0,
            "unique_domains_selected": 0,
        }

    rng = np.random.default_rng(seed)
    work = pd.DataFrame(
        {
            "pos": np.arange(n_total, dtype=np.int64),
            "domain": doms,
            "rand_in_dom": rng.random(n_total),
        }
    )
    work = work.sort_values("rand_in_dom", kind="mergesort")
    if max_per_domain == 1:
        capped = work.drop_duplicates(subset=["domain"], keep="first")
    else:
        capped = work.groupby("domain", sort=False, observed=True).head(max_per_domain)

    pool_pos = capped["pos"].to_numpy(dtype=np.int64)
    rng_pool = np.random.default_rng(seed + 17)
    if len(pool_pos) > target_rows:
        chosen = rng_pool.choice(pool_pos, size=target_rows, replace=False)
    else:
        chosen = pool_pos.copy()

    chosen.sort()
    unique_total_doms = int(pd.Series(doms).nunique())
    unique_sel_doms = int(pd.Series(doms[chosen]).nunique())

    info = {
        "total_available_rows": int(n_total),
        "total_available_domains": unique_total_doms,
        "target_rows": int(target_rows),
        "max_per_domain": int(max_per_domain),
        "seed": int(seed),
        "actual_rows_selected": int(len(chosen)),
        "unique_domains_selected": unique_sel_doms,
        "avg_urls_per_domain_selected": round(len(chosen) / max(unique_sel_doms, 1), 4),
    }
    return chosen, info
