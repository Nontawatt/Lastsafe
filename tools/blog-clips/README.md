# Narrated blog clips

`make_clips.py` adds Thai narration (ElevenLabs voice "Jessica") to the six
explainer clips in `website/blog/video/`.

1. Set the key in your terminal only: `ELEVENLABS_API_KEY` (never commit it).
2. `python tools/blog-clips/make_clips.py`
3. Watch `website/blog/video/ep1.mp4` … `ep6.mp4` before uploading.

Narration text: `narration.json` (one line per scene). Scene pictures: `frames/`.
Test without the API: `python tools/blog-clips/make_clips.py --dry-run --out /tmp/test`.
