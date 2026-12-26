"""Ana deney betiklerinin ortak bölümü: klasörler, parti seçimi, CSV/Excel ve commit denetimi."""
import argparse
import csv
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
VERI = ROOT / "data" / "ana_deney"
ISTEMLER = VERI / "istemler.csv"


def parti_oku(aciklama, *bayraklar):
    """--parti N (zorunlu) ve isteğe bağlı bayrakları okur."""
    p = argparse.ArgumentParser(description=aciklama.splitlines()[0])
    p.add_argument("--parti", type=int, required=True, help="istemler.csv'deki parti numarası")
    for ad, yardim in bayraklar:
        p.add_argument(ad, action="store_true", help=yardim)
    return p.parse_args()


def veri_klasoru(parti):
    return VERI / f"parti{parti}"


def sonuc_klasoru(parti):
    return ROOT / "results" / "ana_deney" / f"parti{parti}"


def goster(yol):
    return Path(yol).relative_to(ROOT).as_posix()


def csv_oku(yol):
    with Path(yol).open(newline="", encoding="utf-8-sig") as f:
        return list(csv.DictReader(f))


def csv_yaz(yol, satirlar, alanlar=None):
    """utf-8-sig: Excel Türkçe harfleri doğru açsın."""
    yol = Path(yol)
    yol.parent.mkdir(parents=True, exist_ok=True)
    with yol.open("w", newline="", encoding="utf-8-sig") as f:
        w = csv.DictWriter(f, fieldnames=alanlar or list(satirlar[0]))
        w.writeheader()
        w.writerows(satirlar)


def gecerli_ornekler(parti):
    """Kodu üretilmiş ve sözdizimi geçerli örneklerin kimlikleri."""
    yol = veri_klasoru(parti) / "uretim_ozet.csv"
    if not yol.exists():
        raise SystemExit(f"Önce: python scripts/ana_2_kod_uret.py --parti {parti}")
    return [r["sample_id"] for r in csv_oku(yol) if r["durum"] == "tamam"]


def commitlenmis_mi(yol):
    """Dosyanın son hâli bir commit'te mi? Etiketlerin sıradan önce verildiğinin kanıtı budur."""
    def git(*arg):
        return subprocess.run(["git", *arg, "--", goster(yol)], cwd=ROOT, capture_output=True,
                              text=True, encoding="utf-8").stdout.strip()
    return Path(yol).exists() and bool(git("log", "-1", "--format=%h")) and not git("status", "--porcelain")


def commit_sart(yol, neden):
    if not commitlenmis_mi(yol):
        raise SystemExit(f"Durduruldu: {goster(yol)} henüz commit'lenmemiş.\n{neden}\n"
                         f"  git add {goster(yol)}\n  git commit -m \"...\"")


# ---- Excel ----

def excel_yaz(yol, sayfa_adi, satirlar, genislikler, doldurulacak, secenekler, yonerge):
    """Doldurulacak sütunları sarı, seçmeli sütunları açılır listeli bir Excel tablosu yazar."""
    import openpyxl
    from openpyxl.styles import Alignment, Font, PatternFill
    from openpyxl.utils import get_column_letter
    from openpyxl.worksheet.datavalidation import DataValidation

    if yol.exists():
        raise SystemExit(f"{goster(yol)} zaten var; doldurduklarınız silinmesin diye üzerine yazılmadı.")
    kitap = openpyxl.Workbook()
    s = kitap.active
    s.title = sayfa_adi
    alanlar = list(genislikler)
    s.append(alanlar)
    for r in satirlar:
        s.append([r.get(a, "") for a in alanlar])
    sari, gri = PatternFill("solid", fgColor="FFF2CC"), PatternFill("solid", fgColor="D9E2F3")
    for i, alan in enumerate(alanlar, 1):
        harf = get_column_letter(i)
        s.column_dimensions[harf].width = genislikler[alan]
        s.cell(1, i).font, s.cell(1, i).fill = Font(bold=True), gri
        for n in range(2, len(satirlar) + 2):
            h = s.cell(n, i)
            h.alignment = Alignment(vertical="top", wrap_text=True)
            if isinstance(h.value, str):
                h.data_type = "s"  # "=" ile başlayan kod satırı formül sanılmasın
            if alan in doldurulacak:
                h.fill = sari
            if alan in ("baslangic", "bitis"):
                h.number_format = "hh:mm"
        if alan in secenekler:
            liste = DataValidation(type="list", formula1='"' + ",".join(secenekler[alan]) + '"', allow_blank=True)
            liste.error, liste.showErrorMessage = "Listeden seçin.", True
            s.add_data_validation(liste)
            liste.add(f"{harf}2:{harf}{len(satirlar) + 1}")
    s.freeze_panes = "B2"
    y = kitap.create_sheet("yonerge")
    y.column_dimensions["A"].width = 110
    for satir in yonerge:
        y.append([satir])
        y.cell(y.max_row, 1).alignment = Alignment(wrap_text=True, vertical="top")
    yol.parent.mkdir(parents=True, exist_ok=True)
    kitap.save(yol)


def excel_oku(yol, sayfa_adi):
    import openpyxl
    s = openpyxl.load_workbook(yol, data_only=True)[sayfa_adi]
    satirlar = s.iter_rows(values_only=True)
    alanlar = next(satirlar)
    return [dict(zip(alanlar, r)) for r in satirlar if r[0]]


def yazi(x):
    return "" if x is None else str(x).strip()
