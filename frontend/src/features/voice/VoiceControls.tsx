import { useRef, useState } from "react";
import { api } from "../../api/client";

interface VoiceControlsProps {
  disabled: boolean;
  onTranscript: (text: string) => void;
}

export function VoiceControls({ disabled, onTranscript }: VoiceControlsProps) {
  const [recording, setRecording] = useState(false);
  const [status, setStatus] = useState<string | null>(null);
  const recorderRef = useRef<MediaRecorder | null>(null);
  const chunksRef = useRef<Blob[]>([]);

  async function toggleRecording() {
    if (recording && recorderRef.current) {
      recorderRef.current.stop();
      setRecording(false);
      return;
    }
    setStatus(null);
    try {
      if (!navigator.mediaDevices?.getUserMedia || typeof MediaRecorder === "undefined") {
        setStatus("Mic recording unavailable");
        return;
      }
      const stream = await navigator.mediaDevices.getUserMedia({ audio: true });
      chunksRef.current = [];
      const recorder = new MediaRecorder(stream);
      recorder.ondataavailable = (ev) => {
        if (ev.data.size > 0) chunksRef.current.push(ev.data);
      };
      recorder.onstop = async () => {
        stream.getTracks().forEach((t) => t.stop());
        const blob = new Blob(chunksRef.current, { type: recorder.mimeType || "audio/webm" });
        if (blob.size === 0) return;
        setStatus("Transcribing…");
        try {
          const { transcript } = await api.transcribeAudio(blob, blob.type);
          if (transcript) onTranscript(transcript);
          setStatus(null);
        } catch {
          setStatus("ASR unavailable");
        }
      };
      recorderRef.current = recorder;
      recorder.start();
      setRecording(true);
    } catch {
      setStatus("Microphone permission denied");
    }
  }

  return (
    <div className="flex items-center gap-2">
      <button
        type="button"
        disabled={disabled}
        onClick={() => void toggleRecording()}
        className={`rounded-lg border px-2.5 py-2 text-xs font-medium transition disabled:opacity-40 ${
          recording
            ? "border-rose-500 bg-rose-500/20 text-rose-200"
            : "border-slate-700 bg-slate-900 text-slate-300 hover:border-slate-500"
        }`}
        title="Push-to-talk via server-side /api/audio/transcribe"
      >
        {recording ? "Stop Rec" : "Voice"}
      </button>
      {status && <span className="text-xs text-slate-400">{status}</span>}
    </div>
  );
}
