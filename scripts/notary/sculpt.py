"""Sculpt, animate, export and photograph the Notary. blender -b -P sculpt.py -- OUTPUT"""
from pathlib import Path
import math
import sys
import bpy
from mathutils import Vector

OUT = Path(sys.argv[sys.argv.index('--') + 1])
OUT.mkdir(parents=True, exist_ok=True)
bpy.ops.wm.read_factory_settings(use_empty=True)
sc = bpy.context.scene
TAU = math.tau
sc.frame_start, sc.frame_end, sc.render.fps = 1, 73, 24

def mat(name, rgb, rough=.35, metal=0, coat=0, subsurface=0):
    m=bpy.data.materials.new(name)
    m.diffuse_color=(*rgb,1)
    m.use_nodes=True
    p=m.node_tree.nodes.get('Principled BSDF')
    for key,v in [('Base Color',(*rgb,1)),('Roughness',rough),('Metallic',metal),
                  ('Coat Weight',coat),('Subsurface Weight',subsurface)]:
        p.inputs[key].default_value=v
    return m

plum=mat('Aubergine lacquer',(.165,.022,.073),.38,0,.23,.045)
lit=mat('Mulberry lip',(.225,.038,.09),.37,0,.22)
sucker=mat('Rose suction cups',(.56,.16,.25),.39,0,.18)
ivory=mat('Ivory cuttlebone',(.86,.64,.41),.35,0,.24,.055)
pearl=mat('Raised nacre',(.98,.82,.59),.31,0,.28)
lining=mat('Deep bottle green enamel',(.014,.11,.096),.30,.26,.26)
silk=mat('Cream silk waistcoat',(.76,.56,.34),.48)
gold=mat('Worn jeweller’s brass',(.63,.34,.105),.24,.82)
black=mat('Obsidian cornea',(.022,.007,.033),.12,.15,.65)
mint=mat('Verdigris iris',(.055,.56,.42),.30,.1,.25)
wax=mat('Oxblood sealing wax',(.30,.012,.026),.27,.13,.36)
patina=mat('Celadon sealing wax',(.23,.44,.28),.29,.21,.32)
paper=mat('Laid paper',(.90,.77,.55),.64)
ink=mat('Engraving',(.15,.16,.12),.55)
glint=mat('Corneal highlight',(.92,.97,.86),.18)
darkgold=mat('Recessed bronze',(.23,.103,.042),.38,.68)
scene_floor=mat('Dusty mauve sweep',(.26,.17,.285),.72)

def mesh(name,verts,faces,m,smooth=True,sub=0):
    geo=bpy.data.meshes.new(name)
    geo.from_pydata(verts,[],faces)
    geo.update()
    ob=bpy.data.objects.new(name,geo)
    sc.collection.objects.link(ob)
    geo.materials.append(m)
    for p in geo.polygons:p.use_smooth=smooth
    if sub:
        mod=ob.modifiers.new('Sculpt smoothing','SUBSURF')
        mod.levels=mod.render_levels=sub
    return ob

def empty(name,loc=(0,0,0)):
    ob=bpy.data.objects.new(name,None)
    sc.collection.objects.link(ob)
    ob.location=loc
    return ob

def parent(ob,root):
    bpy.context.view_layer.update()
    ob.parent=root
    ob.matrix_parent_inverse=root.matrix_world.inverted()
    return ob

def ball(name,loc,dims,m,rot=(0,0,0)):
    bpy.ops.mesh.primitive_uv_sphere_add(segments=36,ring_count=24,location=loc)
    ob=bpy.context.object
    ob.name=name
    ob.scale=dims
    ob.rotation_euler=rot
    ob.data.materials.append(m)
    for p in ob.data.polygons:p.use_smooth=True
    return ob

def loft(name,rings,m,n=72,sub=1):
    """Cross-sections: x, y, z, x radius, y radius, rim undulation, fluting."""
    verts=[]
    for cx,cy,z,rx,ry,w,flute in rings:
        for i in range(n):
            a=TAU*i/n
            rib=1+flute*(.55*math.cos(5*a+.6*z)+.45*math.cos(8*a-.34*z))
            lip=.55*math.sin(3*a+.48)+.45*math.sin(5*a-.8)
            verts.append((cx+rx*rib*math.cos(a),cy+ry*rib*math.sin(a),z+w*lip))
    faces=[tuple(reversed(range(n)))]
    for j in range(len(rings)-1):
        for i in range(n):
            b=j*n; k=(i+1)%n
            faces.append((b+i,b+k,b+k+n,b+i+n))
    faces.append(tuple((len(rings)-1)*n+i for i in range(n)))
    return mesh(name,verts,faces,m,sub=sub)

def sweep(name,knots,m,flat=1,sides=14,steps=6):
    """Catmull-Rom centreline and smoothly tapering elliptical cross-sections."""
    p=[Vector(k[:3]) for k in knots];rs=[k[3] for k in knots]
    samples=[]
    def interp(a,b,c,d,t):
        return .5*((2*b)+(-a+c)*t+(2*a-5*b+4*c-d)*t*t+(-a+3*b-3*c+d)*t**3)
    for j in range(len(p)-1):
        ids=[max(0,j-1),j,j+1,min(len(p)-1,j+2)]
        for k in range(steps):
            t=k/steps
            samples.append((interp(*(p[i] for i in ids),t),max(.003,interp(*(rs[i] for i in ids),t))))
    samples.append((p[-1],max(.003,rs[-1])))
    verts=[]; weights=[]; side=None
    for i,(pt,r) in enumerate(samples):
        tangent=(samples[min(len(samples)-1,i+1)][0]-samples[max(i-1,0)][0]).normalized()
        if side is None:
            ref=Vector((0,1,0)) if abs(tangent.y)<.9 else Vector((1,0,0))
            side=tangent.cross(ref).normalized()
        else:side=(side-tangent*side.dot(tangent)).normalized()
        up=tangent.cross(side).normalized()
        for k in range(sides):
            a=TAU*k/sides
            verts.append(pt+r*(math.cos(a)*side+flat*math.sin(a)*up))
            weights.append(i/(len(samples)-1))
    faces=[tuple(reversed(range(sides)))]
    for j in range(len(samples)-1):
        for i in range(sides):
            b=j*sides; k=(i+1)%sides
            faces.append((b+i,b+k,b+k+sides,b+i+sides))
    faces.append(tuple((len(samples)-1)*sides+i for i in range(sides)))
    return mesh(name,verts,faces,m),weights

def line(name,points,r,m):
    return sweep(name,[(*v,r) for v in points],m,sides=9,steps=5)[0]

def torus(name,loc,r,wire,m,ratio=1,tilt=0):
    verts=[];n=64;k=10
    for i in range(n):
        a=TAU*i/n
        for j in range(k):
            b=TAU*j/k
            x=(r+wire*math.cos(b))*math.cos(a)
            z=(r*ratio+wire*math.cos(b))*math.sin(a)
            verts.append((loc[0]+x*math.cos(tilt)-z*math.sin(tilt),loc[1]+wire*math.sin(b),loc[2]+x*math.sin(tilt)+z*math.cos(tilt)))
    faces=[(i*k+j,((i+1)%n)*k+j,((i+1)%n)*k+(j+1)%k,i*k+(j+1)%k) for i in range(n) for j in range(k)]
    return mesh(name,verts,faces,m)

def patch(name,outline,bulge,m):
    center=sum((Vector(p) for p in outline),Vector())/len(outline)
    vs=[center+Vector((0,-bulge,0))]+[Vector(p) for p in outline]
    ob=mesh(name,vs,[(0,i+1,(i+1)%len(outline)+1) for i in range(len(outline))],m)
    sol=ob.modifiers.new('Folded edge','SOLIDIFY');sol.thickness=.045
    bevel=ob.modifiers.new('Soft fabric rim','BEVEL');bevel.width=.018;bevel.segments=3
    return ob

def lathe(name,xy,profile,m):
    n=72;verts=[(xy[0]+r*math.cos(TAU*i/n),xy[1]+r*math.sin(TAU*i/n),z) for r,z in profile for i in range(n)]
    faces=[tuple(reversed(range(n)))]+[(row*n+i,row*n+(i+1)%n,(row+1)*n+(i+1)%n,(row+1)*n+i) for row in range(len(profile)-1) for i in range(n)]+[tuple((len(profile)-1)*n+i for i in range(n))]
    return mesh(name,verts,faces,m)

# The construction drawing is measured in a 400 × 500 orthographic portrait.
# u/v register the approved silhouette; depth is explicitly sculpted, in the same units.
import numpy as np
from mathutils import Quaternion
unit=.01
elev=math.radians(18)
right=Vector((1,0,0)); up=Vector((0,math.sin(elev),math.cos(elev)))
front=Vector((0,-math.cos(elev),math.sin(elev)))
def point(u,v,d):
    return unit*((u-200)*right+(408-v)*up+d*front)
def ground(u,v,z=0):
    return point(u,v,((v-408)*math.cos(elev)+z/unit)/math.sin(elev))
def arm(name,knots,m,flat=1):
    return sweep(name,[(*point(u,v,d),r*unit) for u,v,d,r in knots],m,flat=flat,sides=22,steps=8)
def strand(name,knots,m,flat=1):
    return arm(name,knots,m,flat)[0]
def oval(name,u,v,d,rx,rz,rd,m,tilt=0):
    ob=ball(name,point(u,v,d),(unit*rx,unit*rd,unit*rz),m)
    ob.rotation_euler=(Quaternion(right,-elev) @ Quaternion((0,1,0),-math.radians(tilt))).to_euler()
    return ob
def spline(p,t):
    n=len(p);i=int(t)%n;t=t-int(t)
    a,b,c,d=[p[(i+k)%n] for k in (-1,0,1,2)]
    return .5*(2*b+(-a+c)*t+(2*a-5*b+4*c-d)*t*t+(-a+3*b-3*c+d)*t**3)
def plate(name,outline,center,rim,swelling,back,m,*,layers=18,front_map=False,paint=None):
    """Closed sculpt with a convex face, turned edge, thick return and rounded back."""
    contour=[Vector(p) for p in outline]
    mid=Vector(center)
    vs=[];uv=[];ring_count=len(contour)*4
    section=[(max(.012,math.sin(math.pi*i/(2*layers))),rim+swelling*math.cos(math.pi*i/(2*layers)),True) for i in range(layers+1)]
    section +=[(math.cos(math.pi*i/(2*layers))*.995,rim-back*math.sin(math.pi*i/(2*layers)),False) for i in range(1,layers+1)]
    for frac,d,is_front in section:
        for i in range(ring_count):
            pos=mid+(spline(contour,i/4)-mid)*max(.012,frac)
            u,v=pos;depth=d
            if front_map and is_front:
                # The overhanging ivory face curls forward at the left lip and down toward the right eye.
                depth+=7*math.sin((u+v)*.045)*frac**3
                depth+=(float(relief[min(999,max(0,int(2*v))),min(799,max(0,int(2*u)))])-.5)*5.5
            vs.append(point(u,v,depth));uv.append((u/400,1-v/500))
    faces=[tuple(range(ring_count))]
    for j in range(len(section)-1):
        for i in range(ring_count):
            k=(i+1)%ring_count;a=j*ring_count
            faces.append((a+i,a+i+ring_count,a+k+ring_count,a+k))
    faces.append(tuple(reversed(range((len(section)-1)*ring_count,len(section)*ring_count))))
    ob=mesh(name,vs,faces,m)
    # Align winding for mirrored and hand-traced outlines.
    import bmesh
    bm=bmesh.new();bm.from_mesh(ob.data);bmesh.ops.recalc_face_normals(bm,faces=list(bm.faces));bm.to_mesh(ob.data);bm.free()
    if front_map or paint:
        ob.data.materials.append(paint or facing)
        # Recomputing normals preserves polygon order.
        for poly in ob.data.polygons:
            if poly.index<=layers*ring_count:poly.material_index=1
        layer=ob.data.uv_layers.new(name='Nacre drawing')
        for loop in ob.data.loops:layer.data[loop.index].uv=uv[loop.vertex_index]
    return ob
def piping(name,pts,r,m):
    return line(name,[point(*p) for p in pts],r*unit,m)
def fabric(name,rows,m,trim=()):
    """Loft a tailored, double-sided folded panel along curved hem-to-neck sections."""
    rows=[[Vector(k) for k in row] for row in rows]
    def interpolate(row,t):
        i=min(int(t),len(row)-2);f=t-i
        a,b,c,d=[row[max(0,min(i+k,len(row)-1))] for k in (-1,0,1,2)]
        return .5*(2*b+(-a+c)*f+(2*a-5*b+4*c-d)*f*f+(-a+3*b-3*c+d)*f**3)
    nx=(len(rows[0])-1)*6+1;ny=(len(rows)-1)*6+1
    grid=[]
    for j in range(ny):
        for i in range(nx):
            v=interpolate([interpolate(row,i/6) for row in rows],j/6)
            grid.append(point(*v))
    ob=mesh(name,grid,[(j*nx+i,j*nx+i+1,(j+1)*nx+i+1,(j+1)*nx+i) for j in range(ny-1) for i in range(nx-1)],m)
    sol=ob.modifiers.new('Turned fabric thickness','SOLIDIFY');sol.thickness=.025
    bevel=ob.modifiers.new('Soft hem','BEVEL');bevel.width=.010;bevel.segments=2
    for side in trim:
        ids=range(nx) if side=='top' else range((ny-1)*nx,ny*nx)
        line('Continuous gilt embroidery',[grid[k] for k in ids],.015,gold)
    return ob

maps=Path(sys.argv[sys.argv.index('--')+2]) if len(sys.argv)>sys.argv.index('--')+2 else Path(__file__).with_name('pigments')
def mapped(m,filename,name):
    tex=m.node_tree.nodes.new('ShaderNodeTexImage');image=bpy.data.images.load(str(maps/filename))
    image.name=name;image.pack();tex.image=image
    m.node_tree.links.new(tex.outputs['Color'],m.node_tree.nodes.get('Principled BSDF').inputs['Base Color'])
    return tex
facing=mat('Hand-painted nacre face',(.82,.66,.48),.34,.04,.30)
mapped(facing,'mantle-pigment.png','Cuttlebone striation')
height_img=bpy.data.images.load(str(maps/'mantle-relief.png'))
height_img.colorspace_settings.name='Non-Color'
relief=np.empty(800*1000*4,dtype=np.float32);height_img.pixels.foreach_get(relief)
relief=relief.reshape((1000,800,4))[::-1,:,0].copy()
bpy.data.images.remove(height_img)
mapped(plum,'skin-pigment.png','Mottled aubergine glaze')
flank=mat('Bronzed nacre flank',(.55,.28,.21),.34,.16,.28)
mapped(flank,'mantle-flank.png','Crest flank pigment')
mapped(paper,'vellum.png','Laid vellum grain')
def fuse_sculpt(parts,active,voxel):
    bpy.ops.object.select_all(action='DESELECT')
    for part in parts:part.select_set(True)
    bpy.context.view_layer.objects.active=active
    bpy.ops.object.join()
    bpy.ops.object.transform_apply(location=True,rotation=True,scale=True)
    active.data.remesh_voxel_size=voxel
    bpy.ops.object.voxel_remesh()
    polish=active.modifiers.new('Relax the sculpt','SMOOTH')
    polish.factor=.85;polish.iterations=4
    bpy.ops.object.modifier_apply(modifier=polish.name)
    detail=active.modifiers.new('Retain the silhouette','DECIMATE');detail.ratio=.42
    bpy.ops.object.modifier_apply(modifier=detail.name)
    for poly in active.data.polygons:poly.use_smooth=True
    return active

# Root all four curls in one soft lower mantle. Their first sections are deep
# inside the smaller abdominal core, above the garment opening.
legs=[]
for label,knots in [
 ('Near planted curl',[(149,308,-9,16),(132,324,-11,20),(121,345,-4,20),(119,363,-8,18),(105,379,6,18),(84,400,45,17),(58,414,62,18),(42,413,58,18),(35,395,56,14),(42,380,58,8),(52,376,60,6),(58,381,60,4),(56,387,61,1)]),
 ('Far planted curl',[(195,312,-15,17),(218,329,-17,24),(253,348,-17,21),(281,352,-14,19),(302,358,-12,18),(316,375,-4,15),(309,397,4,13),(289,400,4,10),(282,387,-2,7),(287,378,-3,5),(295,377,0,3),(298,381,0,1)]),
 ('Back curl',[(177,314,-20,17),(191,328,-34,23),(202,346,-41,18),(213,379,-38,13),(222,394,-28,9),(239,395,-25,7),(245,385,-29,2)]),
 ('Rear left curl',[(146,311,-21,14),(136,333,-38,20),(139,349,-49,17),(143,376,-54,11),(155,386,-55,8),(165,382,-56,4),(165,377,-58,1)])]:
    legs.append(strand(label,knots,plum))
belly=oval('Mantle and four planted arms',169,302,-14,62,55,40,plum)
fuse_sculpt([belly,*legs],belly,.018)

# Pattern the jacket all the way around the torso. Each sleeve is united to the
# body before its cuff, neckline and hem are opened and the cloth is lined.
cloth_edges=mat('Tailoring cut surfaces',(.04,.04,.04))
columns=120
def closed_sections(name,rings,fabrics):
    count=len(rings[0]);rows=len(rings)
    faces=[tuple(reversed(range(count)))]
    faces += [(j*count+i,j*count+(i+1)%count,(j+1)*count+(i+1)%count,(j+1)*count+i)
              for j in range(rows-1) for i in range(count)]
    faces.append(tuple(range((rows-1)*count,rows*count)))
    obj=mesh(name,sum(rings,[]),faces,lining)
    obj.data.materials.append(silk);obj.data.materials.append(cloth_edges)
    for i,poly in enumerate(obj.data.polygons):
        poly.material_index=2 if i in (0,len(faces)-1) else fabrics[(i-1)%count]
    import bmesh
    bm=bmesh.new();bm.from_mesh(obj.data);bmesh.ops.recalc_face_normals(bm,faces=list(bm.faces));bm.to_mesh(obj.data);bm.free()
    return obj

profile=[(210,53,43,60),(221,74,52,71),(242,95,61,82),(267,102,62,84),(293,98,59,80),(315,98,56,82),(336,108,53,87),(349,116,52,90)]
def cloth_point(row,a):
    v,rx,df,db=profile[row];t=row/(len(profile)-1)
    c=math.cos(a);wave=math.sin(7*a+.5)*3*t*t
    x=171+(rx+wave)*math.sin(a)
    d=-10+(df if c>=0 else db)*c+wave*c
    # Long pointed front, softly flared back tails and an elevated side hem.
    v+=t**3*(24*max(0,c)**6-18*math.sin(a)**4+8*max(0,-c)**2*math.cos(3*a))
    return point(x,v,d)
angles=[-math.pi+TAU*i/columns for i in range(columns)]
rings=[[cloth_point(j,a) for a in angles] for j in range(len(profile))]
garment=closed_sections('Tailored frock and waistcoat',rings,[int(-.91<a<1.10) for a in angles])
# Match the embroidery and the buttons to the actual panel surface.
for a in (-.91,1.10):
    line('Waistcoat piping',[cloth_point(j,a) for j in range(1,len(profile))],.012,darkgold)
for j in (4,5,6):
    pos=cloth_point(j,.37)+front*.016
    ob=ball('Inset button bezel',pos,(.057,.029,.058),darkgold)
    ball('Domed waistcoat button',pos+front*.016,(.043,.031,.045),gold)
# The back is an upright band sewn into the jacket's neckline. At the two
# open ends the cloth folds into pointed leaves, away from the head.
def shoulder(row,a):
    j=int(row)
    return cloth_point(j,a).lerp(cloth_point(j+1,a),row-j)

def collar_seam(a):
    s=math.sin(a)
    row=1.16+1.51*max(s,0)**3
    return shoulder(row,a)

stand_angles=[math.radians(92+218*i/104) for i in range(105)]
stand=[]
for t in (-.18,0,.16,.37,.62,.85,1):
    ring=[]
    for a in stand_angles:
        s,c=math.sin(a),math.cos(a)
        seam=collar_seam(a)
        radial=Vector((s,-c,0))
        rise=.170+.094*max(0,-c)-.051*max(0,s)
        # A hollow turn rounds the top without moving the seam off the coat.
        stand_out=.006+.162*t+.035*math.sin(math.pi*t)
        ring.append(seam+radial*stand_out+Vector((0,0,rise*t)))
    stand.append(ring)
n=len(stand_angles)
faces=[(j*n+i,(j+1)*n+i,(j+1)*n+i+1,j*n+i+1)
       for j in range(len(stand)-1) for i in range(n-1)]
collar_ob=mesh('Turned ivory stand collar',sum(stand,[]),faces,ivory)
lining_mod=collar_ob.modifiers.new('Cloth thickness','SOLIDIFY')
lining_mod.thickness=.019
lining_mod.offset=0
# A slim stitched line defines the fold. Each point sits back from the cloth lip.
line('Gilt collar edge',stand[-1],.008,darkgold)

def uv_depth(p):
    return (p.x/unit+200,408-p.dot(up)/unit,p.dot(front)/unit)

near=[uv_depth(stand[j][-3]) for j in (-1,-2,-4,-5)]
far=[uv_depth(stand[j][2]) for j in (-1,-3,-5)]
# The near leaf has a longer swept point and a convex roll across its root.
fabric('Near folded collar leaf',[
    [near[0],(98,203,5),(75,190,-5),(48,180,-14)],
    [near[1],(94,206,16),(70,194,-1),(44,179,-14)],
    [near[2],(102,229,24),(76,214,11),(44,179,-14)],
    [near[3],(109,239,28),(88,224,14),(48,181,-13)],
],ivory)
fabric('Far folded collar leaf',[
    [far[0],(278,230,-10),(287,222,-8),(301,210,-6)],
    [far[1],(281,236,-10),(291,229,-7),(303,209,-6)],
    [far[2],(281,246,-10),(288,235,-6),(301,213,-5)],
],ivory)

# Clasped sample. The hand itself makes an open C around the wax.
examining,_=arm('Examining arm',[(220,276,-6,16),(245,288,-6,20),(274,298,-3,21),(309,298,-3,18),
 (337,287,8,16),(359,269,20,14),(376,247,30,13),(378,223,37,11),(370,204,44,9),(353,196,52,7),
 (339,199,55,4.2),(330,205,55,1.8)],plum)
thumb=strand('Specimen thumb',[(335,286,9,6),(344,279,17,11),(346,268,28,9),(339,259,40,8),
 (329,255,48,6),(318,253,53,3.8),(313,251,54,1.2)],plum)
specimen=plate('Celadon wax casting',[(304,220),(310,211),(321,207),(334,202),(346,206),(357,213),(359,226),(357,241),(349,253),(335,258),(318,255),(307,251),(301,240)],(331,231),53,5,7,patina)
def loop2(name,uv,d,r,m):
    return piping(name,[(x,y,d) for x,y in uv]+[(uv[0][0],uv[0][1],d)],r,m)
loop2('Relieved rim',[(330+24*math.cos(TAU*i/48),231+21*math.sin(TAU*i/48)-5*math.cos(TAU*i/48)) for i in range(48)],60,1.85,patina)
emblem=[(0,-1),(.34,-.32),(1,0),(.38,.28),(0,1),(-.28,.4),(-1,0),(-.33,-.33)]
loop2('Mint specimen emblem',[(331+17*x,232+16*y-3*x) for x,y in emblem],61,2.1,patina)

# Die at contact; the arm morph and carriage lift together for the idle pose.
foot=ground(158,445,.115);sx,sy=foot.x,foot.y
stroke=.56;press_root=empty('Stamp carriage')
profile=[(.423,.115),(.431,.124),(.431,.155),(.427,.188),(.425,.246),(.415,.264),(.309,.305),(.239,.355),(.194,.389),(.194,.414),(.213,.430),(.213,.455),(.179,.469),(.161,.482),(.164,.515),(.193,.531),(.20,.558)]
stamp=lathe('Brass seal die',(sx,sy),[(r,z+stroke) for r,z in profile],gold);parent(stamp,press_root)
for r,z in [(.427,.126),(.421,.245),(.212,.435),(.184,.528)]:
    parent(lathe('Turned bronze bead',(sx,sy),[(r,z+stroke),(r+.006,z+.008+stroke),(r,z+.014+stroke)],darkgold),press_root)
hand,weights=arm('Writing tentacle',[(145,250,0,16),(120,265,18,22),(99,288,40,26),(91,307,57,26),(98,319,76,23),
    (124,317,91,22),(150,330,103,23),(162,351,109,25),(159,373,120,18),(157,381,127,11)],plum)
press=hand
# Reconcile the terminal grip with the turned brass ferrule in world space.
end=point(157,381,127);anchor=Vector((sx,sy,.47));offset=anchor-end
for vert,w in zip(press.data.vertices,weights):
    t=min(1,max(0,(w-.66)/.34));vert.co+=offset*(t*t*(3-2*t))
    q=min(1,max(0,(w-.43)/.51));vert.co.z+=stroke*q*q*(3-2*q)
press.shape_key_add(name='Rest');key=press.shape_key_add(name='Press')
for i,w in enumerate(weights):
    t=min(1,max(0,(w-.43)/.51));key.data[i].co.z-=stroke*t*t*(3-2*t)
# Sleeve centre lines follow the actual limb tangents. Use its swept rings to
# inherit the cross-section, then allow for the complete pressing movement.
def set_sleeve(arm_obj,stop,spare):
    side=22
    source=arm_obj.data.vertices
    sections=[]; braid=None
    for step in range(stop+1):
        pts=[source[step*side+i].co.copy() for i in range(side)]
        center=sum(pts,Vector())/side
        ratio=step/stop
        ring=[center+(p-center).normalized()*((p-center).length+spare+.025*ratio**2) for p in pts]
        sections.append(ring)
        if step==stop-1:braid=ring
    sleeve=closed_sections('Cut sleeve',sections,[0]*side)
    union=garment.modifiers.new('Set in sleeve','BOOLEAN')
    union.operation='UNION';union.solver='EXACT';union.object=sleeve;union.material_mode='TRANSFER'
    bpy.context.view_layer.objects.active=garment
    bpy.ops.object.modifier_apply(modifier=union.name)
    bpy.data.objects.remove(sleeve,do_unlink=True)
    line('Brass cuff binding',braid+[braid[0]],.017,gold)
set_sleeve(hand,20,.066)
set_sleeve(examining,22,.083)
fuse_sculpt([examining,thumb],examining,.013)
# Remove the marked construction caps; the body and sleeves are now one open fabric surface.
import bmesh
bm=bmesh.new();bm.from_mesh(garment.data)
cut=[f for f in bm.faces if garment.data.materials[f.material_index]==cloth_edges]
bmesh.ops.delete(bm,geom=cut,context='FACES')
bm.to_mesh(garment.data);bm.free()
solid=garment.modifiers.new('Lined openings','SOLIDIFY');solid.thickness=.029;solid.offset=-1
hem=garment.modifiers.new('Rounded cloth edge','BEVEL');hem.width=.007;hem.segments=2

before=set(sc.objects)
plate('Cranium and cheek mass',[(117,159),(142,141),(204,133),(251,133),(271,148),(281,172),(278,194),(272,219),
     (265,246),(242,252),(218,253),(202,264),(186,278),(169,288),(152,261),(128,235),(114,213),(110,189)],
     (198,198),6,44,74,plum)
# Five fleshy points sweep toward the raised impression, leaving the jacket visible between them.
for name,knots in [
 ('Near cheek fold',[(133,186,32,14),(142,212,33,16),(164,230,37,14),(180,248,43,12),(180,264,40,9),(172,281,37,3)]),
 ('Near facial arm',[(177,219,43,12),(191,237,47,14),(189,250,51,13),(181,262,52,10),(174,276,51,3)]),
 ('Centre facial arm',[(215,218,49,11),(219,238,54,13),(221,265,54,12),(228,291,54,10),(241,307,54,6),(250,311,55,1)]),
 ('Far facial arm',[(240,211,45,11),(245,227,48,13),(248,250,51,10),(262,277,49,10),(273,291,47,6),(280,293,46,1)]),
 ('Outer facial arm',[(261,207,35,8),(267,222,39,9),(268,243,40,10),(273,258,41,7),(284,268,42,4),(291,268,43,1)])]:
    # Bury and taper each root inside the cheek so no tube cap breaks the face.
    u,v,d,r=knots[0]
    knots=[(u-2,v-9,d-15,.6),(u-1,v-4,d-7,r*.65)]+knots
    strand(name,knots,plum,flat=1.09)
# The bridge and orbital cushions belong to the same facial sculpt as the cheeks.
oval('Bridge cartilage',239,223,45,13,23,20,plum,12)
oval('Near orbital cushion',193,208,32,37,29,25,plum,-8)
oval('Far orbital cushion',259,194,30,23,30,20,plum,25)
cheek=sc.objects['Cranium and cheek mass']
fuse_sculpt([ob for ob in set(sc.objects)-before if ob.type=='MESH'],cheek,.014)

from mathutils.bvhtree import BVHTree
def surface_tree(ob):
    return BVHTree.FromPolygons([ob.matrix_world@v.co for v in ob.data.vertices],
                                [list(p.vertices) for p in ob.data.polygons])
def surface_depth(tree,u,v):
    hit=tree.ray_cast(point(u,v,200),-front,4)[0]
    if hit is None:raise ValueError(f'No sculpted support at {u:.1f}, {v:.1f}')
    return hit.dot(front)/unit
skin_surface=surface_tree(cheek)
# A single painted cornea carries the iris in its own UVs. This avoids
# coplanar strokes and keeps the mark continuous when viewed from the side.
eye_paint=mat('Polished violet eye',(.045,.018,.052),.28,.04,.16)
eye_tex=bpy.data.images.new('W iris enamel',width=256,height=256,alpha=True)
yy,xx=np.mgrid[0:256,0:256];xx=(xx+.5)/128-1;yy=1-(yy+.5)/128
dist=np.full_like(xx,10.)
glyph=[(-.36,-.23),(-.19,.33),(.03,-.05),(.23,.28),(.49,-.30)]
for (x1,y1),(x2,y2) in zip(glyph,glyph[1:]):
    dx,dy=x2-x1,y2-y1
    t=np.clip(((xx-x1)*dx+(yy-y1)*dy)/(dx*dx+dy*dy),0,1)
    dist=np.minimum(dist,np.hypot(xx-x1-t*dx,yy-y1-t*dy))
mask=np.clip((.083-dist)*128+.5,0,1)[:,:,None]
rgb=np.array([.115,.044,.126])*(1-mask)+np.array([.19,.82,.67])*mask
pixels=np.concatenate([rgb,np.ones((256,256,1))],axis=2).astype(np.float32)
eye_tex.pixels.foreach_set(pixels.ravel());eye_tex.pack()
tex=eye_paint.node_tree.nodes.new('ShaderNodeTexImage');tex.image=eye_tex
eye_paint.node_tree.links.new(tex.outputs['Color'],eye_paint.node_tree.nodes.get('Principled BSDF').inputs['Base Color'])
def set_eye(name,cx,cy,rx,ry,angle):
    n=72;theta=math.radians(angle)
    def coord(x,y):
        return cx+x*math.cos(theta)+y*math.sin(theta),cy-x*math.sin(theta)+y*math.cos(theta)
    def outline(a):
        return rx*math.cos(a),ry*math.sin(a)*(.65+.35*abs(math.sin(a)))
    # Continuous tissue from the face to the aperture. The upper lid is thicker.
    slope_x=(surface_depth(skin_surface,cx+2,cy)-surface_depth(skin_surface,cx-2,cy))/4
    slope_y=(surface_depth(skin_surface,cx,cy+2)-surface_depth(skin_surface,cx,cy-2))/4
    def slope(u,v):return slope_x*(u-cx)+slope_y*(v-cy)
    boundary=[coord(*outline(TAU*i/n)) for i in range(n)]
    base=max(surface_depth(skin_surface,u,v)-slope(u,v) for u,v in boundary)+2.4
    rings=[]
    for factor,blend,lip in [(1.48,0,-1.7),(1.38,.13,0),(1.25,.44,1.3),(1.12,.84,2),(1.045,1,1.6),(1,1,0)]:
        row=[]
        for i in range(n):
            a=TAU*i/n;x,y=outline(a)
            u,v=coord(x*factor,y*factor-max(0,-math.sin(a))*(factor-1)*7)
            d=(1-blend)*surface_depth(skin_surface,u,v)+blend*(base+slope(u,v))+lip
            row.append(point(u,v,d))
        rings.append(row)
    quads=[(j*n+i,j*n+(i+1)%n,(j+1)*n+(i+1)%n,(j+1)*n+i) for j in range(len(rings)-1) for i in range(n)]
    mesh(name+' continuous lids',sum(rings,[]),[f[::-1] for f in quads],plum)
    verts=[];uv=[]
    for j in range(16):
        t=1-j/16
        for i in range(n):
            x,y=outline(TAU*i/n);u,v=coord(x*t,y*t)
            verts.append(point(u,v,base+slope(u,v)+4.8*(1-t*t)))
            uv.append((.5+.5*x*t/rx,.5-.5*y*t/ry))
    verts.append(point(cx,cy,base+4.8));uv.append((.5,.5))
    faces=[(j*n+i,j*n+(i+1)%n,(j+1)*n+(i+1)%n,(j+1)*n+i) for j in range(15) for i in range(n)]
    faces += [(15*n+i,15*n+(i+1)%n,len(verts)-1) for i in range(n)]
    eye=mesh(name+' black cornea',verts,[f[::-1] for f in faces],eye_paint)
    layer=eye.data.uv_layers.new(name='Iris enamel')
    for loop in eye.data.loops:layer.data[loop.index].uv=uv[loop.vertex_index]
set_eye('Near',195,215,22,10,-10)
set_eye('Far',260,198,13,8,47)

# A sprung bridge bears against the cartilage on two pads. The two rims and their
# optically thin lenses use exactly the same basis and closing loop.
lens_mat=mat('Clear optical glass',(.72,.64,.53),.14,.08,.28)
lens_mat.node_tree.nodes.get('Principled BSDF').inputs['Alpha'].default_value=.10
lens_mat.diffuse_color=(.72,.64,.53,.10)
inside=[];pads=[]
for name,x,y,rx,ry,angle,px,py,inner in [
        ('Near',225,234,14.4,9.1,27,235,229,0),
        ('Far',267,225,13.2,8.6,34,247,226,32)]:
    theta=math.radians(angle);n=64
    outline=[(x+rx*math.cos(a)*math.cos(theta)+ry*math.sin(a)*math.sin(theta),
              y-rx*math.cos(a)*math.sin(theta)+ry*math.sin(a)*math.cos(theta)) for a in [TAU*i/n for i in range(n)]]
    pad_depth=surface_depth(skin_surface,px,py)
    hits=[skin_surface.ray_cast(point(u,v,200),-front,4)[0] for u,v in outline]
    depth=max([pad_depth+2.6]+[h.dot(front)/unit+1.6 for h in hits if h is not None])
    rim=[point(u,v,depth) for u,v in outline]
    line(name+' rolled spectacle rim',rim+[rim[0]],.0105,gold)
    verts=[point(x,y,depth+1.15)]
    for j in range(1,9):
        frac=(j/8)*.986
        verts.extend(point(x+(u-x)*frac,y+(v-y)*frac,depth+1.15*(1-frac*frac)) for u,v in outline)
    faces=[(0,1+i,1+(i+1)%n) for i in range(n)]
    faces += [(1+j*n+i,1+(j+1)*n+i,1+(j+1)*n+(i+1)%n,1+j*n+(i+1)%n) for j in range(7) for i in range(n)]
    glass=mesh(name+' fitted lens',verts,faces,lens_mat)
    inner_joint=rim[inner];inside.append(inner_joint)
    oval(name+' nose pad',px,py,pad_depth+.45,1.9,3.0,1.4,darkgold,angle)
    pads.append(point(px,py,pad_depth+1.3))
    line(name+' pad arm',[inner_joint,inner_joint.lerp(pads[-1],.55)+up*.009,pads[-1]],.009,gold)
middle=(inside[0]+inside[1])/2+up*.032+front*.016
line('Sprung spectacle bridge',[inside[0],inside[0].lerp(middle,.56)+up*.009,middle,
     inside[1].lerp(middle,.56)+up*.009,inside[1]],.010,gold)

# Both the back and the unseen right flank have their own shell volume.
plate('Posterior body of the shell',[(28,92),(48,49),(80,25),(142,33),(182,49),(198,44),(213,45),(228,53),
 (240,65),(246,79),(261,97),(277,120),(286,137),(305,147),(296,168),(285,177),(277,169),
 (268,151),(259,145),(249,150),(240,173),(232,181),(185,163),(134,163),(104,165),(64,135),(32,133)],
 (172,104),9,32,99,flank,layers=27,paint=flank)
plate('Turned back crest tip',[(25,43),(30,33),(33,21),(40,13),(53,6),(62,5),(67,12),(59,21),(49,32),(39,40)],
 (45,24),17,9,14,silk)
outline=[(10,76),(22,83),(31,89),(32,72),(36,48),(42,28),(51,11),(60,5),(73,17),(91,25),
 (118,30),(148,37),(170,44),(191,57),(208,75),(220,98),(232,129),(240,161),(238,179),(234,186),
 (213,179),(189,169),(165,164),(143,163),(128,165),(113,171),(106,170),(103,157),(101,139),
 (94,129),(81,123),(65,124),(50,129),(36,132),(23,128),(14,118),(9,103),(7,88)]
mid=(131,96)
# Sweep the emerald lining and separate gold welt around the lobed, folded aperture.
rim_path=[(8,77),(9,102),(15,121),(24,133),(38,138),(54,135),(68,129),(81,127),
          (93,132),(101,141),(104,155),(105,168),(111,173),(122,171),(136,165),(152,163),(166,164)]
widths=[1,4,7,9,10,10,10,10,10,10,10,9,8,7,5,3,1]
band=[(u,v-w*.66,52) for (u,v),w in zip(rim_path,widths)]
outer=[(u,v+w*.66,54) for (u,v),w in zip(rim_path,widths)]
fabric('Exposed bottle-green mantle return',[band,[(u-1,v,59) for u,v in rim_path],outer],lining)
piping('Brass welt along folded shell',[(u,v+.25,61) for u,v,d in outer],1.8,gold)
piping('Fine inner welt',[(u,v,59) for u,v,d in band],.75,darkgold)
plate('Fluted front cuttlebone',outline,mid,47,47,43,ivory,layers=46,front_map=True)
face_parts=set(sc.objects)-before
gaze=empty('Notary gaze',point(201,238,0))
for part in face_parts:parent(part,gaze)

# Deckled paper follows the ground plane. The die and the wax share its registration.
paper_outline=[(56,440),(89,435),(135,431),(179,427),(228,420),(257,416),(262,422),(278,431),
 (288,440),(306,448),(338,466),(321,470),(288,471),(244,475),(211,475),(169,482),(128,487),
 (95,491),(88,483),(86,474),(74,465),(65,460)]
# A slightly lifted right corner and fine deckling catch a contact shadow.
contour=[Vector(uv) for uv in paper_outline]
edge=[spline(contour,i/5) for i in range(len(contour)*5)]
center=Vector((187,451)); vs=[];tex=[]
for j in range(13):
    f=max(.001,j/12)
    for i,edgept in enumerate(edge):
        u,v=center+(edgept-center)*f
        wave=(.011*math.sin(i*1.1)+.014*math.cos(i*.32))*f**4
        lift=.09*math.exp(-((u-321)/23)**2-((v-466)/13)**2)
        q=ground(u,v,.064+max(-.008,wave)+lift)
        vs.append(q);tex.append((q.x*1.12,q.y*2))
n=len(edge)
paperbody=mesh('Unfolded vellum',vs,[tuple(reversed(range(n)))]+[
 (j*n+i,j*n+(i+1)%n,(j+1)*n+(i+1)%n,(j+1)*n+i) for j in range(12) for i in range(n)],paper)
layer=paperbody.data.uv_layers.new(name='Vellum grain')
for loop in paperbody.data.loops:layer.data[loop.index].uv=tex[loop.vertex_index]
sol=paperbody.modifiers.new('Vellum thickness','SOLIDIFY');sol.thickness=.012
imprint=empty('Wax impression',(sx,sy,.09))
for obj in [loft('Oxblood wax pool',[(sx,sy,.065,.51,.49,0,.053),(sx,sy,.085,.58,.55,.007,.08),
     (sx,sy,.109,.57,.55,.011,.085),(sx,sy,.138,.45,.44,.006,.056),(sx,sy,.120,.38,.35,0,.025)],wax),
     line('Wax beaded rim',[(sx+.40*math.cos(TAU*i/80),sy+.38*math.sin(TAU*i/80),.138) for i in range(81)],.015,wax),
     line('Embossed seal',[(sx+.26*x,sy+.26*y,.137) for x,y in emblem+[emblem[0]]],.018,wax)]:
    parent(obj,imprint)
px,py=ground(248,447,.06)[:2]
line('Fine reference on the document',[(px+.10*x,py+.10*y,.067) for x,y in emblem+[emblem[0]]],.005,ink)
alter=line('Changed stroke',[(0,0,0),(.115,.06,0)],.012,wax)
alter.location=(px,py,.073)

# Give the pigment tile a consistent physical size across volumes; use three planar
# projections selected per polygon so the pattern also continues around the rear.
for ob in list(sc.objects):
    if ob.type!='MESH' or not len(ob.data.materials) or ob.data.materials[0]!=plum:continue
    layer=ob.data.uv_layers.active or ob.data.uv_layers.new(name='Glaze')
    bpy.context.view_layer.update()
    matrix=ob.matrix_world;normal_matrix=matrix.to_3x3().inverted_safe().transposed()
    for poly in ob.data.polygons:
        n=normal_matrix@poly.normal;axis=max(range(3),key=lambda j:abs(n[j]))
        axes=[j for j in range(3) if j!=axis]
        for li in poly.loop_indices:
            pos=matrix@ob.data.vertices[ob.data.loops[li].vertex_index].co
            layer.data[li].uv=(pos[axes[0]]*.92,pos[axes[1]]*.92)

# Equal track names merge the arm's morph, stamp carriage, paper and gaze into two glTF clips.
def track(owner,datapath,frames,name):
    owner.animation_data_create()
    owner.animation_data.action=None
    for frame,value in frames:
        setattr(owner,datapath,value)
        owner.keyframe_insert(data_path=datapath,frame=frame)
    ad=owner.animation_data
    act=ad.action
    slot=getattr(ad,'action_slot',None)
    act.name=name+' / '+owner.name
    tr=ad.nla_tracks.new();tr.name=name
    strip=tr.strips.new(name,1,act)
    if slot is not None:strip.action_slot=slot
    strip.extrapolation='NOTHING'
    ad.action=None
    tr.mute=True
def morph_track(name,values):
    keys=press.data.shape_keys; keys.animation_data_create();keys.animation_data.action=None
    for frame,value in values:
        key.value=value;key.keyframe_insert('value',frame=frame)
    ad=keys.animation_data; act=ad.action;slot=ad.action_slot
    act.name=name+' / arm';tr=ad.nla_tracks.new();tr.name=name
    strip=tr.strips.new(name,1,act);strip.action_slot=slot;strip.extrapolation='NOTHING';ad.action=None;tr.mute=True

for name,matched in [('Match',True),('Changed',False)]:
    pose=[(1,0),(13,0),(29,.27),(34,1),(40,1),(58,0),(73,0)] if matched else [(1,0),(13,0),(32,.90),(47,.90),(57,.80),(73,.80)]
    morph_track(name,pose)
    track(press_root,'location',[(f,(0,0,-stroke*v)) for f,v in pose],name)
    looks=[(1,(-.03,0,.03)),(16,(0,0,0)),(31,(0,0,0)),
           (47,(0,0,0) if matched else (-.11,-.03,-.20)),
           (73,(-.03,0,.03) if matched else (-.14,-.035,-.23))]
    track(gaze,'rotation_euler',looks,name)
    sizes=[(1,.001),(33,.001),(34,1),(73,1)] if matched else [(1,.001),(35,.002),(73,.001)]
    track(imprint,'scale',[(f,(s,s,s)) for f,s in sizes],name)
    visible=.002 if matched else 1
    track(alter,'scale',[(1,(.001,)*3),(4,(visible,)*3),(73,((.001 if matched else 1),)*3)],name)
press_root.location=(0,0,0); key.value=0; gaze.rotation_euler=(.015,0,-.08)
imprint.scale=(.001,)*3;alter.scale=(.001,)*3
alltracks=[t for ob in [press_root,gaze,imprint,alter,press.data.shape_keys] for t in ob.animation_data.nla_tracks]
for t in alltracks:t.mute=False
sc.frame_set(1)
bpy.ops.export_scene.gltf(filepath=str(OUT/'notary.glb'),export_format='GLB',export_animations=True,
                          export_animation_mode='NLA_TRACKS',export_optimize_animation_size=False,export_morph=True,export_yup=True)
# Match is the active scene take in the master file. Both NLA takes remain editable.
for t in alltracks:t.mute=t.name!='Match'
sc.frame_set(1)
world=bpy.data.worlds.new('Plum night studio');sc.world=world;world.use_nodes=True
world.node_tree.nodes['Background'].inputs[0].default_value=(.46,.29,.49,1)
world.node_tree.nodes['Background'].inputs[1].default_value=.58
bpy.ops.mesh.primitive_plane_add(size=200,location=(0,0,.035))
bpy.context.object.data.materials.append(scene_floor)
def aim(ob,at):ob.rotation_euler=(Vector(at)-ob.location).to_track_quat('-Z','Y').to_euler()
for name,loc,power,sz,col in [('Portrait silk',(-4.3,-5,7.3),660,4,(1,.84,.69)),('Ice fill',(4,-4.2,4.2),230,3.8,(.72,.89,1)),('Mantle rim',(2.1,2.5,6.6),860,2.5,(1,.36,.72)),('Back edge',(-3,2,3.6),310,3,(.58,.85,.81))]:
    bpy.ops.object.light_add(type='AREA',location=loc);lamp=bpy.context.object;lamp.name=name
    lamp.data.energy=power;lamp.data.shape='DISK';lamp.data.size=sz;lamp.data.color=col;aim(lamp,(0,0,2.0))
target=point(200,250,0)
bpy.ops.object.camera_add(location=target+front*12);cam=bpy.context.object;sc.camera=cam
cam.data.type='ORTHO';cam.data.ortho_scale=5.04;aim(cam,target)
sc.render.engine='CYCLES';sc.cycles.samples=24;sc.cycles.use_denoising=True
sc.render.resolution_x=800;sc.render.resolution_y=1000;sc.render.resolution_percentage=100
sc.frame_set(48)
bpy.ops.wm.save_as_mainfile(filepath=str(OUT/'notary.blend'))
sc.render.filepath=str(OUT/'notary.png')
bpy.ops.render.render(write_still=True)
