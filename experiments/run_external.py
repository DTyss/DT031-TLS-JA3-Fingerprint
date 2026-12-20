"""Kiểm tra khả năng tổng quát hoá trên tập dữ liệu ngoài (việc 4: CTU-13, CIC-IDS2017, CIRA-CIC-DoHBrw-2020).

Mỗi tập được trích ClientHello bằng ja3lab, gán nhãn lành tính / bất thường theo nhãn của chính tập dữ liệu và
gán nhóm (client lành tính theo host hoặc tệp bắt gói; bất thường theo họ mã độc, công cụ hoặc loại tấn công).
Ở cả ba tập, phía bất thường chỉ gồm một hoặc hai cụm profile, nên không chọn ngưỡng trên nhãn bất thường của
tập ngoài (validation và test sẽ chứa cùng một profile). Thay vào đó có hai chế độ, đều không dùng nhãn tấn công
của tập ngoài để chỉnh tham số:
  A. Chuyển giao nguyên trạng: mô hình và ngưỡng học trên train / validation của dữ liệu đề tài (R.make_split3,
     S1 và S2, 5 seed; hồ sơ nền chỉ LAB như mục 4.5, hoặc thêm mọi trace lành tính công khai của Zeek và FoxIO),
     kiểm thử trên ClientHello lành tính của tập ngoài (nếu không có thì dùng phiên lành tính của test đề tài)
     cộng ClientHello bất thường của tập ngoài.
  B. Học nền tại chỗ (khi tập ngoài có từ 2 nhóm lành tính): hồ sơ nền học trên 60% nhóm lành tính của tập ngoài
     (và một nửa số phiên của các nhóm đó); bộ hai tầng giữ τ* chọn trên validation của đề tài ở cùng seed vì τ
     là khoảng cách Jaccard, có cùng ý nghĩa ở mọi mạng; mô hình học máy dùng ngưỡng phân vị 95 của điểm trên
     tập train vì điểm của chúng không có đơn vị cố định. Kiểm thử trên phần lành tính còn lại cộng mọi ClientHello
     bất thường.
Chỉ số: tỉ lệ phát hiện (recall) và FPR theo ClientHello và theo profile duy nhất, AUROC, AUPRC (chế độ B).
Dùng:  python experiments/run_external.py ctu13 cicids2017 dohbrw2020
Ra:    experiments/results/G_external/<tập>_transfer_*.csv, <tập>_adapt_*.csv, summary.json
"""
from __future__ import annotations

import json
import re
import sys
import warnings
from pathlib import Path

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "experiments"))
import run_experiments as R  # noqa: E402
import run_final as F  # noqa: E402
from ja3lab.detection import build_detectors, run_detector  # noqa: E402
from ja3lab.extract import FIELDS, extract_tree, write_csv  # noqa: E402

RAW = ROOT / "data" / "raw" / "external"
PROC = ROOT / "data" / "processed" / "external"
OUT = R.RES / "G_external"
NUMERIC = ("hello_index", "legacy_version", "n_ciphers", "n_extensions", "has_grease", "ch_segments", "ch_len")


LEAN = {"cicids2017", "dohbrw2020"}         # tệp rất lớn: chỉ giữ luồng mở đầu bằng TLS, đệm 8 KiB mỗi chiều


def safe_unzip(zp: Path, dst: Path) -> None:
    """Giải nén một zip vào dst, chặn đường dẫn thoát ra ngoài dst."""
    import zipfile
    done = dst / ".unzipped"
    if done.exists():
        return
    dst.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(zp) as z:
        for m in z.infolist():
            safe = "/".join(re.sub(r'[<>:"|?*]', "-", part) for part in m.filename.split("/"))   # Windows cấm ':' trong tên tệp
            target = (dst / safe).resolve()
            if not str(target).startswith(str(dst.resolve())):
                raise ValueError(f"đường dẫn không an toàn trong {zp.name}: {m.filename}")
            if m.is_dir():
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            with z.open(m) as src, open(target, "wb") as out:
                while chunk := src.read(1 << 20):
                    out.write(chunk)
    done.write_text("ok", encoding="utf-8")


def units(name: str) -> list[tuple[str, Path]]:
    """Đơn vị trích: mỗi tệp zip (giải nén vào thư mục cùng tên) hoặc mỗi tệp pcap ở thư mục gốc của tập."""
    root = RAW / name
    out = []
    for zp in sorted(root.glob("*.zip")):
        if name == "cicids2017":            # zip nhãn luồng, không phải pcap
            continue
        safe_unzip(zp, root / zp.stem)
        out.append((zp.stem, root / zp.stem))
    for pc in sorted(root.glob("*.pcap*")):
        out.append((pc.stem, pc))
    return out


def extract(name: str) -> pd.DataFrame:
    """Trích ClientHello một lần cho mỗi đơn vị rồi lưu lại (data/processed/external/<tập>/...)."""
    legacy = PROC / f"{name}_clienthellos.csv"
    if legacy.exists():
        frames = [pd.read_csv(legacy, dtype=str, keep_default_na=False)]
    else:
        frames = []
        for unit, path in units(name):
            out = PROC / name / f"{unit}.csv"
            if not out.exists():
                files = [path] if path.is_file() else None
                root = path.parent if path.is_file() else path
                kw = {"max_stream_bytes": 8192, "tls_only": True} if name in LEAN else {}
                rows, errors, stats = extract_tree(root, name, files=files, **kw)
                for r in rows:
                    r["pcap"] = f"{unit}/{r['pcap']}"
                write_csv(rows, out, FIELDS)
                write_csv(stats, PROC / name / f"{unit}_filestats.csv")
                print(f"   {name}/{unit}: {len(stats)} tệp, {sum(s.get('packets', 0) for s in stats)} gói, {len(rows)} ClientHello", flush=True)
            frames.append(pd.read_csv(out, dtype=str, keep_default_na=False))
    df = pd.concat(frames, ignore_index=True)
    df["ts"] = df.ts.astype(float)
    for c in NUMERIC:
        df[c] = pd.to_numeric(df[c], errors="coerce").fillna(0).astype(int)
    return df


def finish(df: pd.DataFrame) -> pd.DataFrame:
    """Bỏ bản ghi trùng hoàn toàn, thêm khoá profile, job_id = nhóm (để dùng lại các hàm của R)."""
    df = df[df.role.isin(["benign", "anomalous"])].copy()
    df["ts_ms"] = (df.ts * 1000).round().astype("int64")
    df = df.drop_duplicates(subset=["client_ip", "client_port", "server_ip", "server_port", "ts_ms", "ja3", "hello_index"])
    df["profile_key"] = [R.profile_key(r) for r in df.to_dict("records")]
    df["job_id"] = df.group
    df["session_id"] = [f"{p}:{s}:{h}" for p, s, h in zip(df.pcap, df.stream, df.hello_index)]
    return df.reset_index(drop=True)


# ------------------------------------------------------------------ gán nhãn theo từng tập
def label_ctu13(df: pd.DataFrame) -> pd.DataFrame:
    """CTU-13: pcap botnet chỉ chứa lưu lượng của máy bị nhiễm, theo nhãn của tập thì mọi luồng là botnet;
    pcap normal-capture chứa lưu lượng của các máy bình thường. Nhóm: họ botnet / host bình thường."""
    man = {l.split()[1]: dict(kv.split("=", 1) for kv in l.split()[2:4])
           for l in (RAW / "ctu13" / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines() if l.strip()}
    fam = df.pcap.map(lambda p: man[p]["family"])
    df = df.assign(family=fam, role=np.where(fam == "normal", "benign", "anomalous"))
    df["group"] = np.where(df.role == "benign", "host_" + df.client_ip, df.family)
    return finish(df)


def label_cicids2017(df: pd.DataFrame) -> pd.DataFrame:
    """CIC-IDS2017 (thứ Tư): nhãn lấy từ CSV luồng có nhãn (GeneratedLabelledFlows), khớp theo 4-tuple ở cả hai
    chiều; ClientHello không khớp luồng nào bị bỏ. Nhóm: host client (lành tính) / loại tấn công (bất thường)."""
    import zipfile
    with zipfile.ZipFile(RAW / "cicids2017" / "GeneratedLabelledFlows.zip") as z:
        member = next(m for m in z.namelist() if m.endswith("Wednesday-workingHours.pcap_ISCX.csv"))
        with z.open(member) as f:
            flows = pd.read_csv(f, encoding="latin-1", skipinitialspace=True, low_memory=False,
                                usecols=lambda c: c.strip() in ("Source IP", "Source Port", "Destination IP", "Destination Port", "Label"))
    flows.columns = [c.strip() for c in flows.columns]
    flows = flows.dropna(subset=["Source IP"])
    lab: dict[tuple, set] = {}
    for a, pa, b, pb, l in flows[["Source IP", "Source Port", "Destination IP", "Destination Port", "Label"]].itertuples(index=False):
        k1 = (str(a), str(int(pa)), str(b), str(int(pb)))
        lab.setdefault(k1, set()).add(str(l).strip())
        lab.setdefault((k1[2], k1[3], k1[0], k1[1]), set()).add(str(l).strip())
    labels = [lab.get((r.client_ip, r.client_port, r.server_ip, r.server_port), set()) for r in df.itertuples()]
    attack = [sorted(x - {"BENIGN"}) for x in labels]
    role = ["anomalous" if a else ("benign" if x else "unknown") for x, a in zip(labels, attack)]
    df = df.assign(role=role, attack=[a[0] if a else "" for a in attack])
    # CSV chỉ gắn nhãn Heartbleed cho kết nối dài nhất (từ 3:12); 4 kết nối trước đó của cùng máy tấn công, cùng công cụ,
    # tới đúng máy chủ bị tấn công trên cổng 444 bị gán BENIGN theo khung giờ. Gán lại cả 5 là Heartbleed.
    hb = (df.client_ip == "172.16.0.1") & (df.server_ip == "192.168.10.51") & (df.server_port == "444")
    df.loc[hb, "role"], df.loc[hb, "attack"] = "anomalous", "Heartbleed"
    df["group"] = np.where(df.role == "anomalous", df.attack, "host_" + df.client_ip)
    df["family"] = df.group
    return finish(df)


def label_dohbrw2020(df: pd.DataFrame) -> pd.DataFrame:
    """CIRA-CIC-DoHBrw-2020: nhãn theo tệp. Trong pcap của công cụ đường hầm (dns2tcp, dnscat2, iodine), theo cách
    gán nhãn của tập (theo IP máy chủ DoH), chỉ ClientHello gửi tới máy chủ DoH là bất thường, các kết nối khác bị bỏ;
    mọi ClientHello trong pcap của trình duyệt là lành tính. Nhóm: công cụ / trình duyệt và máy chủ DoH."""
    unit = df.pcap.str.split("/").str[0]
    mal = unit.str.startswith("MaliciousDoH-")
    tool = unit.str.extract(r"MaliciousDoH-([a-z0-9]+)-", expand=False)
    doh = df.sni.str.contains(DOH_SNI, case=False, regex=True) | df.server_ip.isin(DOH_IP)
    role = np.where(~mal, "benign", np.where(doh, "anomalous", "unknown"))
    df = df.assign(role=role)
    df["group"] = np.where(mal, tool, unit.str.replace("BenignDoH_NonDoH-", "", regex=False))
    df["family"] = df.group
    return finish(df)


DOH_SNI = r"dns\.google|cloudflare-dns\.com|dns\.quad9\.net|adguard"
DOH_IP = {"1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", "9.9.9.11", "149.112.112.11", "149.112.112.112",
          "176.103.130.130", "176.103.130.131"}
LABELERS = {"ctu13": label_ctu13, "cicids2017": label_cicids2017, "dohbrw2020": label_dohbrw2020}


# ------------------------------------------------------------------ đánh giá
def score_rows(name, mode, baseline, scenario, seed, alerts, scores, y, test, anom_mask) -> list[dict]:
    first_a = (~test.profile_key.duplicated()).to_numpy() & (y == 1)
    first_b = (~test.profile_key.duplicated()).to_numpy() & (y == 0)
    rows = []
    for m in F.NAMES:
        a, sc = alerts[m], scores[m]
        rec = {"dataset": name, "mode": mode, "baseline": baseline, "scenario": scenario, "seed": seed, "model": m,
               "recall": float(a[y == 1].mean()), "fpr": float(a[y == 0].mean()),
               "recall_profile": float(a[first_a].mean()), "fpr_profile": float(a[first_b].mean()),
               "auroc": F.fast_auroc(y, sc), "auprc": F.fast_auprc(y, sc),
               "n_benign": int((y == 0).sum()), "n_anom": int(y.sum())}
        for fam in sorted(test[anom_mask].family.unique()):
            sel = (test.family == fam).to_numpy() & (y == 1)
            rec[f"recall_{fam}"] = float(a[sel].mean())
        rows.append(rec)
    return rows


def transfer(name: str, ext: pd.DataFrame, own: pd.DataFrame, dets: dict) -> pd.DataFrame:
    """Chế độ A: mô hình và ngưỡng học trên dữ liệu đề tài, kiểm thử trên tập ngoài."""
    anom, ext_ben = ext[ext.role == "anomalous"], ext[ext.role == "benign"]
    public_benign = own[(own.dataset != "lab") & (own.role == "benign")]
    rows = []
    for baseline in ("lab", "lab+public"):
        for scenario in ("S1_temporal", "S2_random"):
            for seed in R.SEEDS:
                train, val, test = R.make_split3(own, scenario, seed)
                if baseline == "lab+public":
                    train = pd.concat([train, public_benign])
                ben = ext_ben if len(ext_ben) else test[test.role == "benign"]
                tx = pd.concat([ben, anom], ignore_index=True)
                y = np.r_[np.zeros(len(ben), int), np.ones(len(anom), int)]
                alerts, scores, _ = F.run_all(train, val, tx, seed, dets)
                rows += score_rows(name, "A", baseline, scenario, seed, alerts, scores, y, tx, y == 1)
    raw = pd.DataFrame(rows)
    R.save(raw, OUT / f"{name}_transfer_raw.csv")
    summ = raw.groupby(["baseline", "scenario", "model"], sort=False).mean(numeric_only=True).drop(columns="seed").round(3).reset_index()
    R.save(summ, OUT / f"{name}_transfer_summary.csv")
    return summ


def adapt(name: str, ext: pd.DataFrame, own: pd.DataFrame, dets: dict) -> pd.DataFrame:
    """Chế độ B: hồ sơ nền học trên lành tính của tập ngoài, không dùng nhãn tấn công của tập ngoài."""
    ben, anom = ext[ext.role == "benign"], ext[ext.role == "anomalous"]
    groups = sorted(ben.group.unique())
    rows, keep = [], []
    for seed in R.SEEDS:
        rng = np.random.default_rng(seed)
        perm = list(rng.permutation(groups))
        train_g = set(perm[:max(1, int(round(0.6 * len(groups))))])
        if len(train_g) == len(groups):
            train_g = set(perm[:-1])
        tr = ben[ben.group.isin(train_g)]
        hold = tr.groupby("group", group_keys=False).sample(frac=0.5, random_state=seed)
        train = tr.drop(hold.index)
        test = pd.concat([hold, ben[~ben.group.isin(train_g)], anom], ignore_index=True)
        y = (test.role == "anomalous").astype(int).to_numpy()
        tau = R.tau_star(*R.make_split3(own, "S2_random", seed)[:2])[0]       # τ* của đề tài, cùng seed
        trr, ter = R.records(train), R.records(test)
        alerts, scores = {}, {}
        for m, fac in dets.items():
            if m == "sim_twotier":
                continue
            dec = run_detector(fac, trr, ter)
            alerts[m] = np.array([d.alert for d in dec])
            scores[m] = alerts[m].astype(float)
        st = R.twotier_score(train, test)
        scores["sim_twotier"], alerts["sim_twotier"] = st, st > tau
        scores["sim_fixed"], alerts["sim_fixed"] = st, st > R.TAU
        xtr, xte = F.onehot(trr, ter)
        for m in F.ML:
            s_tr, s_te = F.ml_scores(m, xtr, xte, seed)
            scores[m], alerts[m] = s_te, s_te > np.quantile(s_tr, 0.95)
        rows += score_rows(name, "B", "tai_cho", "-", seed, alerts, scores, y, test, y == 1)
        keep.append(("S1_temporal", seed, y, alerts, scores))
    raw = pd.DataFrame(rows)
    R.save(raw, OUT / f"{name}_adapt_raw.csv")
    summ = raw.groupby(["model"], sort=False).mean(numeric_only=True).drop(columns="seed").round(3).reset_index()
    R.save(summ, OUT / f"{name}_adapt_summary.csv")
    return summ, keep


def adapt_bootstrap(name: str, keep: list) -> None:
    """Bootstrap ghép cặp cho chế độ B (chạy sau cùng vì lâu nhất với tập lớn)."""
    ci, diff = F.paired_bootstrap(keep, list(F.NAMES))
    R.save(diff[diff.scenario == "S1_temporal"].drop(columns="scenario"), OUT / f"{name}_adapt_bootstrap_paired.csv")


def run_dataset(name: str) -> tuple[dict, list | None]:
    df = LABELERS[name](extract(name))
    b, a = df[df.role == "benign"], df[df.role == "anomalous"]
    stats = {"clienthello": int(len(df)), "lanh_tinh": int(len(b)), "bat_thuong": int(len(a)),
             "profile_lanh_tinh": int(b.profile_key.nunique()), "profile_bat_thuong": int(a.profile_key.nunique()),
             "nhom_lanh_tinh": int(b.group.nunique()), "nhom_bat_thuong": int(a.group.nunique()),
             "profile_chung": int(len(set(b.profile_key) & set(a.profile_key)))}
    print(f"== {name}: {stats}", flush=True)
    own = R.load()
    sslbl, _ = R.load_sslbl()
    dets = build_detectors(R.CFG, sslbl)
    res, keep = {"stats": stats}, None
    if len(a):
        res["transfer"] = transfer(name, df, own, dets).to_dict("records")
    if len(a) and stats["nhom_lanh_tinh"] >= 2:
        summ, keep = adapt(name, df, own, dets)
        res["adapt"] = summ.to_dict("records")
    else:
        res["adapt"] = "bỏ qua: cần từ 2 nhóm client TLS lành tính trong chính tập này"
    return res, keep


def main() -> int:
    sys.stdout.reconfigure(encoding="utf-8")
    warnings.filterwarnings("ignore")
    OUT.mkdir(parents=True, exist_ok=True)
    PROC.mkdir(parents=True, exist_ok=True)
    summary = OUT / "summary.json"
    for name in sys.argv[1:] or list(LABELERS):
        res, keep = run_dataset(name)
        done = json.loads(summary.read_text(encoding="utf-8")) if summary.exists() else {}   # đọc lại ngay trước khi ghi
        done[name] = res
        R.save(done, summary)
        print(f"== {name}: đã ghi summary.json", flush=True)
        if keep is not None:
            adapt_bootstrap(name, keep)
            print(f"== {name}: xong bootstrap chế độ B", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
