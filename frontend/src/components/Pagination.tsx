import { fmtNumber } from "@/utils/format";

export function Pagination({ page, pages, total, onPage }: { page: number; pages: number; total: number; onPage: (p: number) => void }) {
  return (
    <div className="row" style={{ justifyContent: "flex-end", marginTop: 12 }}>
      <span className="faint" style={{ fontSize: 12 }}>
        {fmtNumber(total)} kết quả · trang {page} / {Math.max(pages, 1)}
      </span>
      <button className="btn btn-sm" disabled={page <= 1} onClick={() => onPage(page - 1)}>
        ← Trước
      </button>
      <button className="btn btn-sm" disabled={page >= pages} onClick={() => onPage(page + 1)}>
        Sau →
      </button>
    </div>
  );
}
