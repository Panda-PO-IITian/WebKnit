# WebKnit — Unsupervised Clustering Methodology (K-Means & DBSCAN, Block 4)

- **Canonical Implementation**: [`ml/clustering/sampling.py`](../ml/clustering/sampling.py), [`kmeans.py`](../ml/clustering/kmeans.py), [`dbscan.py`](../ml/clustering/dbscan.py), [`clustering_metrics.py`](../ml/clustering/clustering_metrics.py), [`cluster_analysis.py`](../ml/clustering/cluster_analysis.py).
- **Strict Unsupervised Rule**: Class labels (`0 = legitimate`, `1 = phishing`) are **never** passed into `KMeans.fit`, `MiniBatchKMeans.fit`, `DBSCAN.fit`, preprocessing scalers, or sampling functions. Labels are used strictly **post-hoc** to inspect the empirical composition and ARI/NMI diagnostics of already-formed clusters.

---

## 1. Domain-Aware Unsupervised Sampling (`ml/clustering/sampling.py`)

In WebKnit's training corpus (`463,898` rows across `218,763` registrable domains), naive uniform random sampling over-represents mega-domains hosting hundreds or thousands of structurally identical URLs, distorting both K-Means centroids and DBSCAN local densities.
- **Solution**: `sample_domain_aware_indices(train_domains, target_rows, max_per_domain=1, seed=42)` deterministically caps every `registrable_domain` to at most `1` URL before shuffling and selecting `target_rows`.
- **Result**: Every clustering sample (`30,000` for exact K-Means; `5,000` pilot & `10,000` scaled run for DBSCAN) has **1.00 URL per unique registrable domain** (`30,000`, `5,000`, and `10,000` distinct websites respectively).

---

## 2. K-Means Clustering Design

- **Feature Space**: Primary experiments use Experiment C (`distribution_aware`: selective `log1p` on 18 skewed counts/lengths + `StandardScaler`), fit strictly on `train` (`463,898` rows), plus a controlled comparison against a `PCA-90%` (`15D`) reduced representation at the selected `K`.
- **Cluster Count Investigation (`K = 2..10`)**:
  1. **Exact `KMeans(n_init=10, max_iter=300, random_state=42)`** on `30,000` unique-domain training URLs (`~0.36–2.59 s` per `K`).
  2. **Scalable `MiniBatchKMeans(batch_size=4096, n_init=10, random_state=42)`** on all `463,898` training URLs (`~0.46–2.40 s` per `K`) to benchmark full-corpus behavior.
- **Internal Selection Criteria**: Evaluates Inertia (elbow curve), Silhouette score (`n = 8,000` deterministic sample), Davies-Bouldin Index (lower is better), and Calinski-Harabasz score (higher is better). Explicitly avoids forcing `K = 2` merely because labels are binary; selects `K` over `K >= 3` via composite internal quality (`K = 3` also achieved the global maximum Silhouette `0.3249` and maximum Calinski-Harabasz `5,347.0`).
- **Validation Projection & Neutral Profiling**: Projects all `134,831` locked validation URLs onto the training-fitted centroids and reports neutral cluster labels (`Cluster 0`, `Cluster 1`, `Cluster 2`) alongside record counts, unique domains, legitimate/phishing mix, and structural URL feature means.

---

## 3. Resource-Safe DBSCAN Density Clustering Design

Full-corpus DBSCAN on `463,898` rows incurs prohibitive $O(n^2)$ memory/runtime on a `7.33 GB` RAM student laptop. WebKnit enforces hard architectural guardrails (`ml/clustering/dbscan.py`):
1. **Hard Cap (`MAX_DBSCAN_ROWS = 10_000`)** and **RSS Safety Ceiling (`SAFE_RSS_LIMIT_MB = 2,800 MiB`)**.
2. **Two-Stage Execution**:
   - **Stage 1 (`pilot_5k`)**: `5,000` unique-domain training URLs across `16` controlled configurations spanning `standard_36d` (`euclidean`, `min_samples ∈ {15, 30}`) and `dist_aware_pca_13d` (`euclidean` & `cosine`, `min_samples ∈ {15, 20, 30}`).
   - **Data-Driven `eps` Selection**: Computes exact sorted k-nearest-neighbor distance curves (`NearestNeighbors`) and tests `eps` at key elbow quantiles (`55th–90th` percentiles) rather than blind brute-force sweeps.
   - **Stage 2 (`scaled_10k`)**: Because pilot RSS stayed around `326–371 MiB` and fit times were `0.12–1.01 s`, the best non-degenerate internal configuration (`standard_36d`, `euclidean`, `min_samples = 15`, `eps = 2.6756`) safely scaled to `10,000` unique domains (`239.6 MiB` RSS).
3. **Degenerate-Safe Internal Metrics**: Silhouette, Davies-Bouldin, and Calinski-Harabasz are computed strictly over non-noise clusters when `>= 2` valid clusters exist; single-cluster or all-noise runs return `None` with explicit diagnostic flags.
4. **Honest Noise Interpretation**: Points labeled `-1` (`Noise`) are structurally isolated URLs — **not** automatically phishing (empirically `81.08%` phishing and `18.92%` legitimate).
