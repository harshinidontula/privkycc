import { ShieldCheck } from "lucide-react";

export default function BrandLogo({ inverted = false, showTagline = false, size = "md" }) {
  const iconWrap =
    size === "lg"
      ? "h-11 w-11 rounded-xl"
      : "h-9 w-9 rounded-lg";
  const iconSize = size === "lg" ? "h-6 w-6" : "h-5 w-5";
  const titleSize = size === "lg" ? "text-xl" : "text-lg";

  return (
    <div className="flex items-center gap-2.5 select-none">
      <div
        className={`${iconWrap} flex items-center justify-center ${
          inverted
            ? "bg-teal-500/20 text-teal-400 ring-1 ring-teal-400/30"
            : "bg-navy-900 text-teal-400 shadow-sm"
        }`}
      >
        <ShieldCheck className={iconSize} strokeWidth={2.2} />
      </div>
      <div className="leading-tight">
        <div
          className={`${titleSize} font-bold tracking-tight ${
            inverted ? "text-white" : "text-navy-900"
          }`}
        >
          Priv<span className={inverted ? "text-teal-400" : "text-teal-600"}>KYC</span>
        </div>
        {showTagline && (
          <p className={`text-xs ${inverted ? "text-slate-300" : "text-slate-500"}`}>
            Your Identity. Your Privacy. Your Control.
          </p>
        )}
      </div>
    </div>
  );
}
