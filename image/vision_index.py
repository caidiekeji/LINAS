#!/usr/bin/env python3
"""LINAS local vision indexing worker. Reads one image path per stdin line and emits one JSON line per image."""
import json, os, sys
try:
    import sqlite3
except Exception:
    sqlite3 = None
import numpy as np
import cv2
import onnxruntime as ort

BASE = os.environ.get("LINAS_VISION_DIR", "/usr/share/linas/vision")
labels = [x.strip() for x in open(os.path.join(BASE, "imagenet_classes.txt"), encoding="utf-8") if x.strip()]
CN = {
    "person": "人物", "man": "人物", "woman": "人物", "child": "儿童", "dog": "狗", "cat": "猫", "bird": "鸟", "fish": "鱼",
    "car": "汽车", "bicycle": "自行车", "motorcycle": "摩托车", "bus": "公交车", "train": "火车", "airplane": "飞机", "boat": "船",
    "building": "建筑", "house": "房屋", "church": "教堂", "castle": "城堡", "bridge": "桥", "tower": "塔",
    "tree": "树木", "flower": "花卉", "mushroom": "蘑菇", "grass": "草地", "mountain": "山", "volcano": "火山", "beach": "海滩",
    "seashore": "海边", "lake": "湖泊", "river": "河流", "waterfall": "瀑布", "forest": "森林", "desert": "沙漠", "valley": "山谷",
    "food": "食物", "pizza": "披萨", "hamburger": "汉堡", "ice cream": "冰淇淋", "cake": "蛋糕", "coffee": "咖啡", "wine bottle": "酒",
    "laptop": "电脑", "computer": "电脑", "keyboard": "键盘", "monitor": "显示器", "phone": "手机", "camera": "相机", "television": "电视",
    "web site": "屏幕截图", "screen": "屏幕", "book": "书籍", "clock": "时钟", "vase": "花瓶", "chair": "椅子", "table": "桌子", "bed": "床", "lamp": "灯",
    "sunscreen": "户外", "sunglasses": "太阳镜", "umbrella": "雨伞", "backpack": "背包", "handbag": "手提包", "suitcase": "行李箱",
    "sports car": "跑车", "convertible": "敞篷车", "minivan": "面包车", "pickup": "皮卡", "jeep": "越野车", "limousine": "轿车",
    "snowmobile": "雪地摩托", "balloon": "热气球", "kite": "风筝", "parachute": "降落伞", "umbrella": "雨伞",
}
tag_cn = {v: v for v in CN.values()}
sess = ort.InferenceSession(os.path.join(BASE, "mobilenetv2.onnx"), providers=["CPUExecutionProvider"])
in_name = sess.get_inputs()[0].name
out_name = sess.get_outputs()[0].name
detector = cv2.FaceDetectorYN.create(os.path.join(BASE, "yunet.onnx"), "", (320, 320), 0.65, 0.3, 5000)
recognizer = cv2.FaceRecognizerSF.create(os.path.join(BASE, "sface.onnx"), "")

def classify(bgr):
    rgb = cv2.cvtColor(cv2.resize(bgr, (224, 224)), cv2.COLOR_BGR2RGB).astype(np.float32) / 255.0
    rgb = (rgb - np.array([0.485, 0.456, 0.406], dtype=np.float32)) / np.array([0.229, 0.224, 0.225], dtype=np.float32)
    inp = np.transpose(rgb, (2, 0, 1))[None, ...].astype(np.float32)
    logits = sess.run([out_name], {in_name: inp})[0][0].astype(np.float64)
    exp = np.exp(logits - np.max(logits))
    probs = exp / np.sum(exp)
    top = np.argsort(-probs)[:5]
    tags, raw = [], []
    for idx in top:
        if probs[idx] < 0.12: continue
        en = labels[int(idx)] if int(idx) < len(labels) else ""
        raw.append({"label": en, "confidence": round(float(probs[idx]), 4)})
        cn = CN.get(en)
        for word, mapped in CN.items():
            if word in en.split(" "):
                cn = mapped; break
        if cn and cn not in tags: tags.append(cn)
    if not tags and raw: tags.append("其他")
    return tags, raw

def faces(img, w, h):
    detector.setInputSize((w, h))
    _, found = detector.detect(img)
    out = []
    if found is None: return out
    for row in found:
        x, y, bw, bh = [float(v) for v in row[:4]]
        if bw < 16 or bh < 16: continue
        try:
            aligned = recognizer.alignCrop(img, row)
            feat = recognizer.feature(aligned).reshape(-1).astype(float)
            norm = float(np.linalg.norm(feat)) or 1.0
            feat = feat / norm
            out.append({"bbox": [round(x), round(y), round(bw), round(bh)], "score": round(float(row[-1]), 3), "embedding": [round(float(v), 5) for v in feat]})
        except Exception:
            continue
    return out

HOST_DB = os.environ.get("LINAS_HOST_DB_PATH", "")
def index_paused():
    if not HOST_DB or sqlite3 is None: return False
    try:
        with sqlite3.connect(f"file:{HOST_DB}?mode=ro", uri=True, timeout=1) as con:
            row = con.execute("SELECT value FROM system_settings WHERE key = 'ai.index_paused'").fetchone()
            return bool(row and json.loads(row[0]) is True)
    except Exception:
        return False

for line in sys.stdin:
    path = line.rstrip("\n")
    if not path: continue
    result = {"path": path, "ok": False, "tags": [], "labels": [], "faces": [], "width": 0, "height": 0, "error": None}
    try:
        img = cv2.imdecode(np.fromfile(path, dtype=np.uint8), cv2.IMREAD_COLOR)
        if img is None: raise ValueError("无法解码图像")
        h, w = img.shape[:2]
        tags, raw = classify(img)
        result.update({"ok": True, "tags": tags, "labels": raw, "faces": faces(img, w, h), "width": w, "height": h})
    except Exception as e:
        result["error"] = str(e)[:300]
    sys.stdout.write(json.dumps(result, ensure_ascii=False) + "\n")
    sys.stdout.flush()
    if index_paused():
        break
