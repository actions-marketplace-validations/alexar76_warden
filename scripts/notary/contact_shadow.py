"""Bake soft ground occlusion of the static sculpture. Run with GLB and output PNG."""
import json
from pathlib import Path
import struct
import sys
import numpy as np
from PIL import Image, ImageFilter
from scipy.spatial.transform import Rotation

model, target = map(Path, sys.argv[1:])
data = model.read_bytes()
length, = struct.unpack_from('<I', data, 12)
doc = json.loads(data[20:20+length])
binary = data[28+length:]
size, extent = 384, 8
samples = []


def visit(index, parent):
    node = doc['nodes'][index]
    if node['name'] in ('Stamp carriage', 'Writing tentacle', 'Wax impression', 'Changed stroke'):
        return
    local = np.eye(4)
    if 'matrix' in node:
        local = np.asarray(node['matrix']).reshape(4,4).T
    else:
        rot = Rotation.from_quat(node.get('rotation', [0,0,0,1])).as_matrix()
        local[:3,:3] = rot @ np.diag(node.get('scale', [1,1,1]))
        local[:3,3] = node.get('translation', [0,0,0])
    world = parent @ local
    if 'mesh' in node:
        for prim in doc['meshes'][node['mesh']]['primitives']:
            acc = doc['accessors'][prim['attributes']['POSITION']]
            view = doc['bufferViews'][acc['bufferView']]
            offset = view.get('byteOffset', 0) + acc.get('byteOffset', 0)
            verts = np.ndarray((acc['count'],3), '<f4', binary, offset, (view.get('byteStride',12),4))
            pts = np.einsum('ij,kj->ki', world[:3,:3], verts) + world[:3,3]
            assert np.isfinite(pts).all(), node['name']
            samples.append(pts[(pts[:,1] > -.35) & (pts[:,1] < 2)])
    for child in node.get('children', []):
        visit(child, world)


for index in doc['scenes'][doc.get('scene',0)]['nodes']:
    visit(index, np.eye(4))
pts = np.concatenate(samples)
shadow = np.zeros((size,size),dtype=float)
# Near surfaces contribute a tight contact shadow, more distant surfaces a broad penumbra.
for ceiling, radius, intensity in [(1.8,18,.24),(.72,9,.36),(.30,4,.46),(.13,2,.56)]:
    sample = pts[pts[:,1] < ceiling]
    x,z = ((sample[:,[0,2]]/extent+.5)*size).astype(int).T
    mask = np.zeros((size,size),dtype=np.uint8)
    mask[np.clip(z,0,size-1),np.clip(x,0,size-1)] = 255
    layer = Image.fromarray(mask).filter(ImageFilter.MaxFilter(9)).filter(ImageFilter.GaussianBlur(radius))
    shadow = np.maximum(shadow,np.asarray(layer)*intensity)
rgba = Image.new('RGBA',(size,size),(48,26,48,0))
rgba.putalpha(Image.fromarray(shadow.astype(np.uint8)))
rgba.save(target, optimize=True)
