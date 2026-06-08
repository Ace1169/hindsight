"use client";

import { useState } from "react";
import { useTranslations } from "next-intl";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Check } from "lucide-react";

export interface EditMemoryFields {
  text: string;
  context: string;
  factType: "world" | "experience";
  occurredStart: string; // YYYY-MM-DD or "" to clear
  occurredEnd: string;
}

interface EditMemoryFormProps {
  memory: {
    text: string;
    context?: string | null;
    type?: string;
    fact_type?: string;
    occurred_start?: string | null;
    occurred_end?: string | null;
  };
  busy?: boolean;
  onCancel: () => void;
  onSave: (fields: EditMemoryFields) => void;
}

// ISO timestamp -> YYYY-MM-DD for <input type="date">; "" when absent.
function toDateInput(iso: string | null | undefined): string {
  if (!iso) return "";
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? "" : d.toISOString().slice(0, 10);
}

// Form to correct what the LLM extracted: text, type, occurred dates, context.
// (Entity editing is a planned follow-up.)
export function EditMemoryForm({ memory, busy, onCancel, onSave }: EditMemoryFormProps) {
  const t = useTranslations("memoryDetailPanel");
  const [text, setText] = useState(memory.text ?? "");
  const [context, setContext] = useState(memory.context ?? "");
  const [factType, setFactType] = useState<"world" | "experience">(
    (memory.fact_type ?? memory.type) === "experience" ? "experience" : "world"
  );
  const [occurredStart, setOccurredStart] = useState(toDateInput(memory.occurred_start));
  const [occurredEnd, setOccurredEnd] = useState(toDateInput(memory.occurred_end));

  return (
    <div className="space-y-3">
      <div>
        <label className="text-[11px] font-semibold uppercase tracking-wide text-muted-foreground">
          {t("sectionFullText")}
        </label>
        <textarea
          value={text}
          onChange={(e) => setText(e.target.value)}
          className="mt-1 w-full min-h-[100px] p-3 bg-muted/50 rounded-lg border border-border text-sm leading-relaxed text-card-foreground resize-y"
          autoFocus
        />
      </div>

      <div className="grid grid-cols-2 gap-3">
        <div>
          <label className="text-[11px] font-semibold uppercase tracking-wide text-muted-foreground">
            {t("editFieldType")}
          </label>
          <div className="mt-1 flex items-center gap-1 bg-muted rounded-lg p-1 w-fit">
            {(["world", "experience"] as const).map((ft) => (
              <button
                key={ft}
                type="button"
                onClick={() => setFactType(ft)}
                className={`px-3 py-1 rounded-md text-sm font-medium capitalize transition-all ${
                  factType === ft
                    ? "bg-background text-foreground shadow-sm"
                    : "text-muted-foreground hover:text-foreground"
                }`}
              >
                {ft}
              </button>
            ))}
          </div>
        </div>
        <div className="grid grid-cols-2 gap-2">
          <div>
            <label className="text-[11px] font-semibold uppercase tracking-wide text-muted-foreground">
              {t("editFieldOccurredStart")}
            </label>
            <Input
              type="date"
              value={occurredStart}
              onChange={(e) => setOccurredStart(e.target.value)}
              className="mt-1 h-8 text-sm"
            />
          </div>
          <div>
            <label className="text-[11px] font-semibold uppercase tracking-wide text-muted-foreground">
              {t("editFieldOccurredEnd")}
            </label>
            <Input
              type="date"
              value={occurredEnd}
              onChange={(e) => setOccurredEnd(e.target.value)}
              className="mt-1 h-8 text-sm"
            />
          </div>
        </div>
      </div>

      <div>
        <label className="text-[11px] font-semibold uppercase tracking-wide text-muted-foreground">
          {t("editFieldContext")}
        </label>
        <Input
          value={context}
          onChange={(e) => setContext(e.target.value)}
          className="mt-1 h-8 text-sm"
        />
      </div>

      <div className="flex items-center justify-end gap-2">
        <Button variant="ghost" size="sm" disabled={busy} onClick={onCancel}>
          {t("curationCancel")}
        </Button>
        <Button
          size="sm"
          disabled={busy || !text.trim()}
          onClick={() =>
            onSave({ text: text.trim(), context, factType, occurredStart, occurredEnd })
          }
        >
          {busy ? (
            <span className="animate-spin mr-1.5">⏳</span>
          ) : (
            <Check className="h-3.5 w-3.5 mr-1.5" />
          )}
          {t("curationSave")}
        </Button>
      </div>
    </div>
  );
}
