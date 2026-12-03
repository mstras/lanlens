from playwright.sync_api import sync_playwright
def svg(pad):
    s=1024-2*pad; r=s*0.225
    return f'''<svg xmlns="http://www.w3.org/2000/svg" width="1024" height="1024" viewBox="0 0 1024 1024">
<defs><linearGradient id="bg" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#232C42"/><stop offset="1" stop-color="#0F1420"/></linearGradient>
<linearGradient id="g" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#9D8FFF"/><stop offset="1" stop-color="#34D3B0"/></linearGradient>
<radialGradient id="glow" cx=".5" cy=".5" r=".5"><stop offset="0" stop-color="#8B7CF6" stop-opacity=".35"/><stop offset="1" stop-color="#8B7CF6" stop-opacity="0"/></radialGradient></defs>
<rect x="{pad}" y="{pad}" width="{s}" height="{s}" rx="{r}" fill="url(#bg)"/>
<rect x="{pad+3}" y="{pad+3}" width="{s-6}" height="{s-6}" rx="{r-3}" fill="none" stroke="#ffffff" stroke-opacity=".07" stroke-width="6"/>
<g transform="translate(512 512) scale({s/1024})">
<circle r="330" fill="url(#glow)"/>
<circle r="300" fill="none" stroke="url(#g)" stroke-width="76"/>
<circle r="172" fill="none" stroke="url(#g)" stroke-width="22" opacity=".55"/>
<circle r="76" fill="#8B7CF6"/>
<circle cx="212" cy="-212" r="44" fill="#34D3B0" stroke="#141B2A" stroke-width="20"/>
</g></svg>'''
with sync_playwright() as p:
    b=p.chromium.launch(); pg=b.new_page(viewport={"width":1024,"height":1024})
    for name,pad in [("icon",24),("icon-mac",100)]:
        pg.set_content(f'<html><body style="margin:0;background:transparent">{svg(pad)}</body></html>')
        pg.screenshot(path=f"{name}.png",omit_background=True)
