export default function EmptyState({ icon: Icon, title, description, badge }) {
  return (
    <div className="flex flex-col items-center justify-center text-center px-6 py-10 rounded-xl border border-dashed border-slate-200 bg-slate-50/60">
      {Icon && (
        <div className="h-11 w-11 rounded-full bg-white border border-slate-200 flex items-center justify-center text-navy-700 shadow-xs mb-3">
          <Icon className="h-5 w-5" />
        </div>
      )}
      <h4 className="text-sm font-semibold text-navy-900">{title}</h4>
      <p className="mt-1 text-xs text-slate-500 max-w-sm leading-relaxed">{description}</p>
      {badge && (
        <span className="mt-3 inline-flex items-center rounded-full bg-teal-50 px-2.5 py-0.5 text-[11px] font-medium text-teal-700 ring-1 ring-inset ring-teal-600/20">
          {badge}
        </span>
      )}
    </div>
  );
}
