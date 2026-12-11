import jsQR from "jsqr";

const MAX_SCAN_DIMENSION = 1600;

function decodeCanvas(canvas: HTMLCanvasElement): string | null {
  const ctx = canvas.getContext("2d", { willReadFrequently: true });
  if (!ctx) {
    return null;
  }
  const imageData = ctx.getImageData(0, 0, canvas.width, canvas.height);
  const result = jsQR(imageData.data, imageData.width, imageData.height, {
    inversionAttempts: "attemptBoth",
  });
  return result?.data ?? null;
}

export function decodeQrFromVideo(
  video: HTMLVideoElement,
  canvas: HTMLCanvasElement
): string | null {
  if (video.readyState < video.HAVE_CURRENT_DATA) {
    return null;
  }
  const width = video.videoWidth;
  const height = video.videoHeight;
  if (width === 0 || height === 0) {
    return null;
  }

  canvas.width = width;
  canvas.height = height;
  const ctx = canvas.getContext("2d", { willReadFrequently: true });
  if (!ctx) {
    return null;
  }
  ctx.drawImage(video, 0, 0, width, height);
  return decodeCanvas(canvas);
}

export async function decodeQrFromImageBlob(blob: Blob): Promise<string> {
  const objectUrl = URL.createObjectURL(blob);
  try {
    const img = await new Promise<HTMLImageElement>((resolve, reject) => {
      const element = new Image();
      element.onload = () => resolve(element);
      element.onerror = () =>
        reject(new Error("File gambar tidak dapat dibaca. Gunakan format PNG, JPG, atau WebP."));
      element.src = objectUrl;
    });

    const scale = Math.min(
      1,
      MAX_SCAN_DIMENSION / Math.max(img.naturalWidth, img.naturalHeight, 1)
    );
    const width = Math.max(1, Math.round(img.naturalWidth * scale));
    const height = Math.max(1, Math.round(img.naturalHeight * scale));

    const canvas = document.createElement("canvas");
    canvas.width = width;
    canvas.height = height;
    const ctx = canvas.getContext("2d", { willReadFrequently: true });
    if (!ctx) {
      throw new Error("Canvas 2D tidak tersedia di WebView ini.");
    }
    ctx.drawImage(img, 0, 0, width, height);

    const decoded = decodeCanvas(canvas);
    if (!decoded) {
      throw new Error(
        "QR Code tidak terdeteksi pada gambar. Pastikan gambar QR tajam, tidak terpotong, dan cukup kontras."
      );
    }
    return decoded;
  } finally {
    URL.revokeObjectURL(objectUrl);
  }
}
