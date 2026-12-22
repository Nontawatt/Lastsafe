#!/usr/bin/env python3
"""Build the narrated explainer clips for lastsafe.net/blog.

For each episode (1-6) it:
  1. makes one Thai voice line per scene with ElevenLabs (voice "Jessica"),
     reading the text from narration.json,
  2. stretches each scene so the line fits inside it,
  3. renders the scene pictures in frames/ with fades and a red progress bar,
  4. muxes the voice in and writes website/blog/video/epN.mp4.

The API key is read only from the ELEVENLABS_API_KEY environment variable.
It is never written to disk or printed.

Needs: Python 3.8+, ffmpeg and ffprobe on PATH. No pip packages.

Usage:
  python make_clips.py                 # all 6 episodes
  python make_clips.py --episodes 1 3  # only some episodes
  python make_clips.py --dry-run       # silent placeholder audio, no API calls
  python make_clips.py --redo-audio    # ignore cached audio and call the API again

Optional environment variables:
  ELEVENLABS_MODEL     model id (default eleven_v3, which reads Thai)
  ELEVENLABS_VOICE_ID  skip the lookup and use this voice id
  ELEVENLABS_VOICE     voice name to look up (default Jessica)
"""
import argparse
import json
import os
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
FRAMES = HERE / "frames"
AUDIO = HERE / "audio"
NARRATION = HERE / "narration.json"
OUT = HERE.parent.parent / "website" / "blog" / "video"

API = "https://api.elevenlabs.io"
FADE = 0.6        # cross-fade between scenes, seconds
LEAD = 0.35       # silence before each line starts
MIN_SCENE = 4.0   # shortest scene, seconds
TAIL = 0.5        # pause after a line before the next fade starts


def api_request(path, key, data=None, accept="application/json"):
    req = urllib.request.Request(API + path, data=data, method="POST" if data else "GET")
    req.add_header("xi-api-key", key)
    req.add_header("Accept", accept)
    if data:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=120) as r:
            return r.read()
    except urllib.error.HTTPError as e:
        body = e.read().decode("utf-8", "replace")[:500]
        sys.exit(f"ElevenLabs error {e.code} on {path.split('?')[0]}: {body}")


def find_voice(key):
    vid = os.environ.get("ELEVENLABS_VOICE_ID")
    if vid:
        return vid, vid
    want = os.environ.get("ELEVENLABS_VOICE", "Jessica").strip().lower()
    voices = json.loads(api_request("/v1/voices", key)).get("voices", [])
    for v in voices:
        if v.get("name", "").strip().lower().startswith(want):
            return v["voice_id"], v["name"]
    # The account's list may not hold every default voice; try the search API.
    q = urllib.parse.urlencode({"search": want, "page_size": 20})
    res = json.loads(api_request(f"/v2/voices?{q}", key)).get("voices", [])
    for v in res:
        if v.get("name", "").strip().lower().startswith(want):
            return v["voice_id"], v["name"]
    names = ", ".join(sorted(v.get("name", "?") for v in voices)) or "none"
    sys.exit(f'No voice named "{want}" found. Voices on this account: {names}. '
             "Set ELEVENLABS_VOICE_ID to choose one directly.")


def tts(key, voice_id, model, text, dest):
    body = json.dumps({"text": text, "model_id": model}).encode("utf-8")
    audio = api_request(f"/v1/text-to-speech/{voice_id}?output_format=mp3_44100_128",
                        key, data=body, accept="audio/mpeg")
    dest.write_bytes(audio)


def silence(seconds, dest):
    subprocess.run(["ffmpeg", "-y", "-loglevel", "error", "-f", "lavfi", "-i",
                    "anullsrc=r=44100:cl=mono", "-t", f"{seconds:.2f}",
                    "-c:a", "libmp3lame", "-b:a", "64k", str(dest)], check=True)


def duration(path):
    out = subprocess.run(["ffprobe", "-v", "error", "-show_entries", "format=duration",
                          "-of", "default=nw=1:nk=1", str(path)],
                         check=True, capture_output=True, text=True).stdout
    return float(out.strip())


def build(ep, lines, audio_files, dest):
    frames = [FRAMES / f"ep{ep}_{i}.png" for i in range(len(lines))]
    for f in frames:
        if not f.exists():
            sys.exit(f"Missing scene picture {f}")
    alen = [duration(a) for a in audio_files]
    durs = [max(MIN_SCENE, a + LEAD + TAIL + FADE) for a in alen]
    n = len(frames)
    total = sum(durs) - FADE * (n - 1)

    args = ["ffmpeg", "-y", "-loglevel", "error"]
    for f, d in zip(frames, durs):
        args += ["-loop", "1", "-t", f"{d:.3f}", "-framerate", "30", "-i", str(f)]
    for a in audio_files:
        args += ["-i", str(a)]

    fc, prev, off = [], "[0:v]", 0.0
    for i in range(1, n):
        off += durs[i - 1] - FADE
        out = f"[x{i}]"
        fc.append(f"{prev}[{i}:v]xfade=transition=fade:duration={FADE}:offset={off:.3f}{out}")
        prev = out
    fc.append(f"{prev}format=yuv420p,drawbox=x=0:y=ih-6:w='iw*t/{total:.3f}':h=6:"
              f"color=0xE5262B:t=fill[v]")

    # Each scene's audio slot = the time until the next scene starts (last one: its full length).
    ms = int(LEAD * 1000)
    parts = []
    for i in range(n):
        slot = durs[i] - FADE if i < n - 1 else durs[i]
        fc.append(f"[{n + i}:a]aformat=sample_rates=44100:channel_layouts=mono,"
                  f"adelay={ms},apad,atrim=0:{slot:.3f},asetpts=N/SR/TB[a{i}]")
        parts.append(f"[a{i}]")
    fc.append("".join(parts) + f"concat=n={n}:v=0:a=1[a]")

    args += ["-filter_complex", ";".join(fc), "-map", "[v]", "-map", "[a]",
             "-c:v", "libx264", "-preset", "medium", "-crf", "23", "-r", "30",
             "-c:a", "aac", "-b:a", "128k", "-movflags", "+faststart", "-shortest", str(dest)]
    subprocess.run(args, check=True)
    return total


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--episodes", nargs="*", type=int, default=[1, 2, 3, 4, 5, 6])
    p.add_argument("--dry-run", action="store_true", help="silent audio, no API calls")
    p.add_argument("--redo-audio", action="store_true")
    p.add_argument("--out", type=Path, default=OUT)
    a = p.parse_args()

    narration = json.loads(NARRATION.read_text(encoding="utf-8"))
    a.out.mkdir(parents=True, exist_ok=True)
    AUDIO.mkdir(exist_ok=True)

    key = voice_id = None
    model = os.environ.get("ELEVENLABS_MODEL", "eleven_v3")
    if not a.dry_run:
        key = os.environ.get("ELEVENLABS_API_KEY")
        if not key:
            sys.exit("Set ELEVENLABS_API_KEY in this terminal first (do not paste it in chat).")
        voice_id, voice_name = find_voice(key)
        print(f"Voice: {voice_name}  Model: {model}")

    for ep in a.episodes:
        lines = narration[str(ep)]
        files = []
        for i, text in enumerate(lines):
            tag = "dry" if a.dry_run else "tts"
            f = AUDIO / f"ep{ep}_{i}.{tag}.mp3"
            if a.redo_audio or not f.exists():
                if a.dry_run:
                    silence(max(1.5, len(text) * 0.065), f)
                else:
                    print(f"  ep{ep} scene {i}: making voice line")
                    tts(key, voice_id, model, text, f)
            files.append(f)
        dest = a.out / f"ep{ep}.mp4"
        total = build(ep, lines, files, dest)
        print(f"ep{ep}: {dest} ({total:.1f} s)")
    print("Done. Play each clip once before uploading.")


if __name__ == "__main__":
    main()
