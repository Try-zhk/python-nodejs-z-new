"""从公开图源抓一批动漫图，放进 images/ 供伪装站展示。

两个来源，都不需要 key：

  nekos.life  返回 {"url": "https://cdn.nekos.life/..."}
  pic.re      直接返回图片字节

抓到后用 Pillow 解码校验，统一转成 JPEG 并去掉 EXIF。不同来源的图尺寸和
元数据各不相同，统一处理之后看起来像是同一个人自己整理的图库——来源标签、
拍摄设备、编辑软件这些字段留着反而说明了图的出处。

    python3 tools/fetch_images.py [数量] [目标目录]

默认 40 张，目标 images/。重复运行会跳过已存在的文件。
"""
import io
import json
import os
import random
import sys
import time
import urllib.error
import urllib.request

from PIL import Image

UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36")

NEKOS = "https://nekos.life/api/v2/img/{kind}"
NEKOS_KINDS = ("neko", "waifu", "kitsune", "husbando")
PICRE = "https://pic.re/image"

MAX_SIDE = 1280
QUALITY = 82


def fetch(url, timeout=25):
    req = urllib.request.Request(url, headers={
        "User-Agent": UA,
        "Accept": "image/webp,image/*,*/*;q=0.8",
    })
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read()


def normalize(raw):
    """解码、转 RGB、限制尺寸、重新编码，返回 JPEG 字节。"""
    with Image.open(io.BytesIO(raw)) as img:
        img = ImageOps_safe(img)
        img.thumbnail((MAX_SIDE, MAX_SIDE), Image.Resampling.LANCZOS)
        out = io.BytesIO()
        # 不写 exif：来源图的元数据会暴露出处和编辑工具
        img.save(out, "JPEG", quality=QUALITY, optimize=True)
        return out.getvalue()


def ImageOps_safe(img):
    """统一转 RGB，透明背景铺白。"""
    if img.mode in ("RGB", "L"):
        return img.convert("RGB")
    if img.mode in ("RGBA", "LA", "P"):
        rgba = img.convert("RGBA")
        canvas = Image.new("RGB", rgba.size, "white")
        canvas.paste(rgba, mask=rgba.getchannel("A"))
        return canvas
    return img.convert("RGB")


def pick_source():
    """两个来源轮换，neko 系偏多，接近真实图库的构成。"""
    if random.random() < 0.7:
        kind = random.choice(NEKOS_KINDS)
        try:
            payload = json.loads(fetch(NEKOS.format(kind=kind)).decode("utf-8"))
            url = payload.get("url", "")
            if url.startswith("https://"):
                return kind, url
        except Exception:
            pass
    return "pic", PICRE


def main():
    want = int(sys.argv[1]) if len(sys.argv) > 1 else 40
    target = sys.argv[2] if len(sys.argv) > 2 else "images"
    os.makedirs(target, exist_ok=True)

    random.seed()
    got = 0
    attempt = 0
    while got < want and attempt < want * 6:
        attempt += 1
        kind, url = pick_source()
        name = "%s-%03d.jpg" % (kind, got + 1)
        path = os.path.join(target, name)
        if os.path.exists(path):
            got += 1
            continue
        try:
            raw = fetch(url, timeout=30)
            data = normalize(raw)
        except Exception as exc:
            print("skip %-20s %s" % (url[-20:], exc), file=sys.stderr)
            time.sleep(0.3)
            continue
        if len(data) < 4096:
            continue
        # 太小的图不像图库里的东西：neko 系里有一批 192px 的图标，
        # 混在 1280px 的照片旁边很显眼。
        try:
            with Image.open(io.BytesIO(data)) as check:
                if min(check.width, check.height) < 400:
                    continue
        except Exception:
            continue
        with open(path, "wb") as fh:
            fh.write(data)
        got += 1
        print("%-22s %7d bytes" % (name, len(data)))
        time.sleep(0.25)

    total = 0
    try:
        for f in os.listdir(target):
            if f.lower().endswith(".jpg"):
                total += os.path.getsize(os.path.join(target, f))
    except OSError:
        pass
    print("\n共 %d 张，合计 %.1f MB，写入 %s" % (got, total / 1048576.0, target))
    return 0 if got else 1


if __name__ == "__main__":
    sys.exit(main())
