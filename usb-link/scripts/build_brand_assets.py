"""Original CAP USB/IP icons. Build-time Pillow only; runtime uses static PNG/ICO."""
from pathlib import Path
from PIL import Image, ImageDraw
BASE=Path(__file__).resolve().parent.parent/"cap_usbip"/"assets"
BASE.mkdir(parents=True,exist_ok=True)

def canvas(n, artwork, filename):
    scale=4
    im=Image.new("RGBA",(n*scale,n*scale))
    dr=ImageDraw.Draw(im)
    unit=n*scale/24
    def coord(p): return tuple(round(x*unit) for x in p)
    def line(points,color,w=2):
        dr.line([coord(p) for p in points],fill=color,width=max(1,round(w*unit)),joint="curve")
        r=w/2
        for x,y in (points[0],points[-1]):
            dr.ellipse(coord((x-r,y-r,x+r,y+r)),fill=color)
    def box(b,color,w=2,r=2,fill=False):
        dr.rounded_rectangle(coord(b),radius=round(r*unit),fill=color if fill else None,
                             outline=None if fill else color,width=max(1,round(w*unit)))
    def ellipse(b,color,fill=False,w=2):
        dr.ellipse(coord(b),fill=color if fill else None,outline=None if fill else color,width=max(1,round(w*unit)))
    artwork(line,box,ellipse,dr,coord)
    im=im.resize((n,n),Image.Resampling.LANCZOS)
    im.save(BASE/filename)
    return im

def device_icon(line,box,ell,dr,coord):
    box((0.5,0.5,23.5,23.5),"#123B5B",r=5,fill=True)
    # Two linked nodes around a USB trunk, original geometric mark.
    line([(7,16),(7,12),(12,7),(17,12),(17,17)],"#4DD4D3",2.1)
    line([(12,7),(12,19)],"#FFFFFF",2.0)
    ell((10.15,3.3,13.85,7.0),"#FFFFFF",True)
    ell((5.3,15.1,8.7,18.5),"#4DD4D3",True)
    box((15.3,15.3,18.7,18.7),"#4DD4D3",r=.4,fill=True)
    box((10.25,18.1,13.75,21.1),"#FFFFFF",r=.6,fill=True)

def draw(name,color):
    def art(line,box,ellipse,dr,coord):
        if name=="refresh":
            dr.arc(coord((4,4,20,20)),start=42,end=325,fill=color,width=round(2*coord((1,0))[0]))
            line([(16,4),(20,4),(20,8)],color,2)
        elif name=="import":
            box((4,12,20,21),color,1.8,1.5)
            line([(12,3),(12,16)],color,2); line([(8,12),(12,16),(16,12)],color,2)
        elif name=="attach":
            box((3,5,12,13),color,1.8,3); box((12,11,21,19),color,1.8,3)
            line([(9,14),(15,10)],color,2)
        elif name=="detach":
            line([(5,5),(10,10)],color,2); line([(14,14),(19,19)],color,2)
            box((3,3,10,10),color,1.8,2); box((14,14,21,21),color,1.8,2)
            line([(12,5),(12,8)],color,1.7); line([(5,12),(8,12)],color,1.7)
            line([(16,12),(19,12)],color,1.7); line([(12,16),(12,19)],color,1.7)
        elif name=="release":
            line([(12,3),(20,6),(20,12),(18,17),(12,21),(6,17),(4,12),(4,6),(12,3)],color,1.8)
            line([(12,8),(12,13)],color,2); ellipse((11,15.1,13,17.1),color,True)
        elif name=="appearance":
            ellipse((4,4,20,20),color,False,1.8)
            dr.pieslice(coord((4,4,20,20)),90,270,fill=color)
        elif name=="pin":
            line([(7,4),(17,4),(15,8),(15,12),(19,15),(5,15),(9,12),(9,8),(7,4)],color,1.7)
            line([(12,15),(12,21)],color,1.7)
    return art

for sz in (24,32,40,48,64,128,256):
    canvas(sz,device_icon,f"cap-logo-{sz}.png")
im=Image.open(BASE/"cap-logo-256.png")
im.save(BASE/"cap-usbip.ico",sizes=[(16,16),(24,24),(32,32),(48,48),(64,64),(128,128),(256,256)])
for theme,c,d in (("ice","#405468","#A62F35"),("graphite","#C9DBEB","#FF8D97"),("teal","#31594F","#A43743")):
    for name in ("refresh","import","attach","detach","release","appearance","pin"):
        for sz in (16,24,32):
            color="#FFFFFF" if name=="attach" else d if name=="release" else c
            canvas(sz,draw(name,color),f"{theme}-{name}-{sz}.png")
