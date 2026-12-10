package main

import (
	"image"
	"image/color"
	"math"
)

type IconVariant string

const (
	VariantServer IconVariant = "server"
	VariantClient IconVariant = "client"
)

var iconSizes = []int{16, 32, 48, 256}

type rgbaF struct {
	r, g, b, a float64
}

func hexColor(rgb uint32, a float64) rgbaF {
	return rgbaF{
		r: float64((rgb>>16)&0xff) / 255.0,
		g: float64((rgb>>8)&0xff) / 255.0,
		b: float64(rgb&0xff) / 255.0,
		a: a,
	}
}

func lerpColor(c1, c2 rgbaF, t float64) rgbaF {
	if t < 0 {
		t = 0
	} else if t > 1 {
		t = 1
	}
	return rgbaF{
		r: c1.r + (c2.r-c1.r)*t,
		g: c1.g + (c2.g-c1.g)*t,
		b: c1.b + (c2.b-c1.b)*t,
		a: c1.a + (c2.a-c1.a)*t,
	}
}

func blendOver(dst, src rgbaF) rgbaF {
	outA := src.a + dst.a*(1-src.a)
	if outA <= 1e-6 {
		return rgbaF{}
	}
	return rgbaF{
		r: (src.r*src.a + dst.r*dst.a*(1-src.a)) / outA,
		g: (src.g*src.a + dst.g*dst.a*(1-src.a)) / outA,
		b: (src.b*src.a + dst.b*dst.a*(1-src.a)) / outA,
		a: outA,
	}
}

// shieldSDF returns negative distance inside a symmetrical heraldic shield centered at (0,0) in [-1,1]^2.
func shieldSDF(x, y, scale float64) float64 {
	px := math.Abs(x) / scale
	py := y / scale

	const (
		topY      = -0.84
		shoulderY = -0.68
		midY      = 0.04
		botY      = 0.90
		halfW     = 0.76
	)

	// Top gentle arch y_top(px) rises slightly toward center.
	topEdge := topY + 0.14*math.Pow(px/halfW, 2.0)
	if py < topEdge-0.5 {
		return (topEdge - py) * scale
	}

	// Horizontal half-width profile w(py).
	var w float64
	if py <= shoulderY {
		w = halfW
	} else if py <= midY {
		t := (py - shoulderY) / (midY - shoulderY)
		w = halfW * (1.0 - 0.05*t*t)
	} else if py <= botY {
		t := (py - midY) / (botY - midY)
		w = halfW * 0.95 * math.Pow(1.0-math.Pow(t, 1.55), 0.72)
	} else {
		w = 0
	}

	// Distance to top arch and bottom tip.
	dTop := topEdge - py
	dBot := py - botY
	dSide := px - w

	// Approximate signed distance combining vertical and tapered side constraints.
	if py > botY {
		return math.Hypot(px, py-botY) * scale
	}
	if py < topEdge && px > halfW {
		return math.Hypot(px-halfW, topEdge-py) * scale
	}
	// Smooth slope correction on lower taper so outer rim bevel thickness stays continuous.
	if py > midY {
		t := (py - midY) / (botY - midY)
		if t > 1 {
			t = 1
		}
		dSide *= 1.0 - 0.22*t
	}
	return math.Max(math.Max(dTop, dBot), dSide) * scale
}

func roundedRectSDF(x, y, cx, cy, hw, hh, r float64) float64 {
	qx := math.Abs(x-cx) - (hw - r)
	qy := math.Abs(y-cy) - (hh - r)
	outside := math.Hypot(math.Max(qx, 0), math.Max(qy, 0))
	inside := math.Min(math.Max(qx, qy), 0)
	return outside + inside - r
}

func circleSDF(x, y, cx, cy, r float64) float64 {
	return math.Hypot(x-cx, y-cy) - r
}

func segmentSDF(px, py, ax, ay, bx, by float64) float64 {
	pax, pay := px-ax, py-ay
	bax, bay := bx-ax, by-ay
	denom := bax*bax + bay*bay
	h := 0.0
	if denom > 0 {
		h = (pax*bax + pay*bay) / denom
		if h < 0 {
			h = 0
		} else if h > 1 {
			h = 1
		}
	}
	return math.Hypot(pax-bax*h, pay-bay*h)
}

func smoothCoverage(dist, aa float64) float64 {
	if dist <= -aa {
		return 1
	}
	if dist >= aa {
		return 0
	}
	t := (aa - dist) / (2 * aa)
	return t * t * (3 - 2*t)
}

func sampleServerShield(x, y, aa float64) rgbaF {
	var px rgbaF

	outer := shieldSDF(x, y, 0.96)
	if cov := smoothCoverage(outer, aa); cov > 0 {
		grad := (y + 0.85) / 1.75
		base := lerpColor(hexColor(0x12325C, cov), hexColor(0x091A33, cov), grad)
		px = blendOver(px, base)
	}

	// Metallic rim highlight on outer bevel.
	rimDist := math.Abs(outer+0.032) - 0.018
	if cov := smoothCoverage(rimDist, aa); cov > 0 && outer < 0 {
		px = blendOver(px, hexColor(0x5B9BFF, cov*0.42))
	}

	// Inner enterprise royal blue shield.
	inner := shieldSDF(x, y+0.01, 0.80)
	if cov := smoothCoverage(inner, aa); cov > 0 {
		grad := (y + 0.70) / 1.45
		leftCol := lerpColor(hexColor(0x1E6BFF, cov), hexColor(0x0E42D2, cov), grad)
		rightCol := lerpColor(hexColor(0x1353E6, cov), hexColor(0x0A32A3, cov), grad)
		col := leftCol
		if x > 0 {
			col = rightCol
		}
		px = blendOver(px, col)
	}

	// Horizontal and vertical secure tunnel bars inside the central diamond frame.
	hBar := segmentSDF(x, y, -0.30, -0.02, 0.30, -0.02) - 0.034
	vBar := segmentSDF(x, y, 0.0, -0.32, 0.0, 0.28) - 0.034
	if cov := smoothCoverage(math.Min(hBar, vBar), aa); cov > 0 {
		px = blendOver(px, hexColor(0xC6DFFF, cov*0.92))
	}

	// Central white gateway diamond frame.
	diamond := (math.Abs(x) + math.Abs(y+0.02)) * 0.7071
	ring := math.Abs(diamond-0.25) - 0.042
	if cov := smoothCoverage(ring, aa); cov > 0 {
		px = blendOver(px, hexColor(0xFFFFFF, cov*0.98))
	}

	// Core security node dot.
	core := circleSDF(x, y, 0.0, -0.02, 0.115)
	if cov := smoothCoverage(core, aa); cov > 0 {
		px = blendOver(px, hexColor(0xFFFFFF, cov))
	}
	coreInner := circleSDF(x, y, 0.0, -0.02, 0.052)
	if cov := smoothCoverage(coreInner, aa); cov > 0 {
		px = blendOver(px, hexColor(0x165DFF, cov))
	}

	return px
}

func sampleClientShield(x, y, aa float64) rgbaF {
	var px rgbaF

	outer := shieldSDF(x, y, 0.96)
	if cov := smoothCoverage(outer, aa); cov > 0 {
		grad := (y + 0.85) / 1.75
		base := lerpColor(hexColor(0x132B4F, cov), hexColor(0x0A182E, cov), grad)
		px = blendOver(px, base)
	}

	rimDist := math.Abs(outer+0.032) - 0.018
	if cov := smoothCoverage(rimDist, aa); cov > 0 && outer < 0 {
		px = blendOver(px, hexColor(0x7FB5FF, cov*0.45))
	}

	// Inner slate-teal enterprise blue shield matching the client dark-navy header.
	inner := shieldSDF(x, y+0.01, 0.78)
	if cov := smoothCoverage(inner, aa); cov > 0 {
		grad := (y + 0.65) / 1.40
		col := lerpColor(hexColor(0x1877C9, cov), hexColor(0x0D5594, cov), grad)
		if x > 0 {
			col = lerpColor(hexColor(0x1266B0, cov), hexColor(0x0A4478, cov), grad)
		}
		px = blendOver(px, col)
	}

	// Encrypted padlock shackle (upper U-arch).
	shackleCenterY := -0.14
	shackleR := 0.175
	shackleThick := 0.048
	var shackleDist float64
	if y <= shackleCenterY {
		shackleDist = math.Abs(math.Hypot(x, y-shackleCenterY)-shackleR) - shackleThick
	} else if y <= 0.02 {
		leftLeg := math.Abs(x+shackleR) - shackleThick
		rightLeg := math.Abs(x-shackleR) - shackleThick
		shackleDist = math.Min(leftLeg, rightLeg)
	} else {
		shackleDist = 1.0
	}
	if cov := smoothCoverage(shackleDist, aa); cov > 0 {
		px = blendOver(px, hexColor(0xFFFFFF, cov*0.96))
	}

	// Padlock body.
	body := roundedRectSDF(x, y, 0.0, 0.17, 0.27, 0.21, 0.065)
	if cov := smoothCoverage(body, aa); cov > 0 {
		px = blendOver(px, hexColor(0xFFFFFF, cov*0.98))
	}

	// Keyhole cutout inside padlock body.
	keyTop := circleSDF(x, y, 0.0, 0.135, 0.058)
	keyStem := roundedRectSDF(x, y, 0.0, 0.225, 0.030, 0.065, 0.018)
	if cov := smoothCoverage(math.Min(keyTop, keyStem), aa); cov > 0 {
		px = blendOver(px, hexColor(0x0A369D, cov))
	}

	return px
}

// RenderShieldIcon renders an anti-aliased RGBA image of size x size for the given variant.
func RenderShieldIcon(variant IconVariant, size int) *image.NRGBA {
	img := image.NewNRGBA(image.Rect(0, 0, size, size))
	const super = 4
	aa := 1.4 / float64(size*super)

	for py := 0; py < size; py++ {
		for px := 0; px < size; px++ {
			var sumR, sumG, sumB, sumA float64
			for sy := 0; sy < super; sy++ {
				for sx := 0; sx < super; sx++ {
					u := ((float64(px)+(float64(sx)+0.5)/float64(super))/float64(size))*2.0 - 1.0
					v := ((float64(py)+(float64(sy)+0.5)/float64(super))/float64(size))*2.0 - 1.0
					var c rgbaF
					if variant == VariantClient {
						c = sampleClientShield(u, v, aa)
					} else {
						c = sampleServerShield(u, v, aa)
					}
					sumR += c.r * c.a
					sumG += c.g * c.a
					sumB += c.b * c.a
					sumA += c.a
				}
			}
			inv := 1.0 / float64(super*super)
			a := sumA * inv
			var r, g, b float64
			if a > 1e-6 {
				r = (sumR * inv) / a
				g = (sumG * inv) / a
				b = (sumB * inv) / a
			}
			clamp8 := func(v float64) uint8 {
				if v <= 0 {
					return 0
				}
				if v >= 1 {
					return 255
				}
				return uint8(math.Round(v * 255))
			}
			img.SetNRGBA(px, py, color.NRGBA{
				R: clamp8(r),
				G: clamp8(g),
				B: clamp8(b),
				A: clamp8(a),
			})
		}
	}
	return img
}

func RenderShieldIconSet(variant IconVariant) []image.Image {
	imgs := make([]image.Image, 0, len(iconSizes))
	for _, sz := range iconSizes {
		imgs = append(imgs, RenderShieldIcon(variant, sz))
	}
	return imgs
}
