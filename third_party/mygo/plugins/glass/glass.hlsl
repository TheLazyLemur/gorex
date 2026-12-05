// The glass's effect in HLSL (see scene.Effect), as glass.metal is in
// Metal Shading Language and pixels.go draws it on the CPU.

float glassLens(float t, float bezel) {
	if (bezel <= 0 || t >= bezel) {
		return 0;
	}
	float u = 1 - max(t, 0) / bezel;
	float v = 1 - u * u * u * u;
	float a = sqrt(v * sqrt(v));
	float b = u * u * u;
	float n = sqrt(a * a + b * b);
	float s = b / n;
	float c = a / n;
	float st = s / 1.5;
	float ct = sqrt(1 - st * st);
	return (s * ct - c * st) / (c * ct + s * st) / 1.1180340;
}

float2 glassNormal(float2 p, float4 rect, float4 radii) {
	float2 h = rect.zw * 0.5;
	float2 q = p - rect.xy - h;
	float r = q.x < 0 ? (q.y < 0 ? radii.x : radii.w) : (q.y < 0 ? radii.y : radii.z);
	r = min(r * 1.5, min(h.x, h.y));
	float2 a = abs(q) - (h - r);
	float2 sq = float2(sign(q));
	if (a.x > 0 || a.y > 0) {
		float2 m = max(a, 0);
		return sq * m / sqrt(m.x * m.x + m.y * m.y);
	}
	return a.x > a.y ? float2(sq.x, 0) : float2(0, sq.y);
}

float3 glassTone(float3 c, float4 tone) {
	float l = 0.2126 * c.r + 0.7152 * c.g + 0.0722 * c.b;
	float t = tone.x + (tone.y - tone.x) * (1 - pow(max(1 - l, 0), tone.z));
	float k = (tone.y - tone.x) * tone.w;
	return saturate(t + (c - l) * k);
}

// glassLight returns the color of the light beside the glass at the rim
// at p, unpacked, and how much the rim takes it (lightOf): its alpha
// times how near p is within its reach, squared, how squarely the edge's
// normal n faces it, and how near p is the edge (r, in fortieths of its
// reach).
float4 glassLight(float2 p, float2 n, float r, float4 light) {
	float2 d = light.xy - p;
	float dist = length(d);
	if (dist <= 0) {
		return 0;
	}
	float f = max(1 - dist / light.w, 0);
	float k = f * f * max(dot(n, d) / dist, 0) * exp(-r * r);
	float v = light.z;
	float red = floor(v / 262144);
	v -= red * 262144;
	float green = floor(v / 4096);
	v -= green * 4096;
	float blue = floor(v / 64);
	float alpha = v - blue * 64;
	return float4(float3(red, green, blue) / 63, alpha / 63 * k);
}

float4 effect(float2 p, Effect e) {
	float t = max(-sdRoundRect(p, e.rect, e.radii), 0);
	float bezel = e.p0.x;
	float rimWidth = e.p0.w;
	float band = e.p3.w * 0.025;
	float2 n = float2(0, 0);
	if (t < bezel || t < 3 * rimWidth || t < 3 * band) {
		n = glassNormal(p, e.rect, e.radii);
	}
	float2 q = p;
	if (t < bezel) {
		q -= n * (e.p0.y * glassLens(t, bezel));
	}
	float3 c = glassTone(sampleBackdrop(e, q), e.p2);
	c += (e.p1.rgb - c) * e.p1.a;
	if (e.p0.z > 0 && t < 3 * rimWidth) {
		float r = t / rimWidth;
		float a = e.p0.z * exp(-r * r);
		float l = abs(n.y);
		c += (l - c) * a;
	}
	if (e.p3.w > 0 && t < 3 * band) {
		float4 l = glassLight(p, n, t / band, e.p3);
		c += (l.rgb - c) * l.a;
	}
	return float4(c, 1);
}
