"""Extract surface pigment from the approved concept, stripping studio light and background.
python3 reference_materials.py CONCEPT_PNG OUTPUT_DIRECTORY
The sampler produces material maps for solid geometry. No portrait cutout is exported.
"""
import sys
from pathlib import Path
import numpy as np
from PIL import Image, ImageDraw, ImageFilter
from scipy.ndimage import distance_transform_edt, gaussian_filter

source, out = Path(sys.argv[1]), Path(sys.argv[2])
out.mkdir(parents=True, exist_ok=True)
im = Image.open(source).convert('RGB').resize((800,1000),Image.Resampling.LANCZOS)
rgb = np.asarray(im,dtype=float)/255
# Interior of the ivory mantle only. The border is extended from valid pigment.
outline=[(33,88),(37,61),(42,41),(50,20),(60,8),(74,23),(104,31),(147,41),
         (183,56),(200,75),(216,102),(226,133),(231,153),(233,179),
         (215,174),(188,165),(162,160),(142,160),(128,161),(124,148),
         (117,131),(105,123),(88,114),(73,114),(58,117),(42,122),(31,121),
         (22,114),(16,103),(13,83),(22,88)]
mask=Image.new('L',im.size);ImageDraw.Draw(mask).polygon([(2*x,2*y) for x,y in outline],fill=255)
inside=np.asarray(mask)>0
idx=distance_transform_edt(~inside,return_distances=False,return_indices=True)
sample=rgb[idx[0],idx[1]]
blur=gaussian_filter(sample,(17,17,0))
high=sample-blur
albedo=np.clip(np.array([.88,.75,.60])+high*1.35+(blur-np.median(blur[inside],axis=0))*.28,0,1)
Image.fromarray(np.uint8(albedo*255)).save(out/'mantle-pigment.png',optimize=True)
relief=np.clip(.5+high.mean(axis=2)*2.5,0,1)
Image.fromarray(np.uint8(relief*255)).save(out/'mantle-relief.png',optimize=True)
# A real mottled skin swatch from the writing arm, mirrored into a seamless tile.
p=np.asarray(im.crop((144,568,225,646)).resize((192,192),Image.Resampling.LANCZOS)).astype(float)/255
p=p-gaussian_filter(p,(9,9,0))
p=np.clip(np.array([.34,.10,.215])+np.clip(p,-.17,.23)*.45,0,1)
tile=np.vstack([np.hstack([p,p[:,::-1]]),np.hstack([p[::-1],p[::-1,::-1]])])
Image.fromarray(np.uint8(tile*255)).save(out/'skin-pigment.png',optimize=True)

# The exposed rear flank is a distinct, darker nacre layer between the crest and brow.
ridge=[(155,41),(180,50),(196,47),(206,47),(218,52),(232,66),(238,80),
       (252,96),(266,111),(275,131),(286,142),(303,148),(295,164),(285,173),
       (280,161),(272,149),(260,143),(250,146),(242,161),(237,173),
       (234,146),(225,116),(215,93),(200,72),(181,55)]
mask=Image.new('L',im.size);ImageDraw.Draw(mask).polygon([(2*x,2*y) for x,y in ridge],fill=255)
indices=distance_transform_edt(~(np.asarray(mask)>0),return_distances=False,return_indices=True)
sample=rgb[indices[0],indices[1]]
blur=gaussian_filter(sample,(10,10,0))
color=np.clip(.75*blur+.25*np.array([.64,.36,.33])+(sample-blur)*.85,0,1)
Image.fromarray(np.uint8(color*255)).save(out/'mantle-flank.png',optimize=True)

# The laid vellum keeps its real grain and small variations in the paper stock.
patch=np.asarray(im.crop((499,904,535,932))).astype(float)/255
patch=np.clip(np.array([.86,.72,.56])+(patch-gaussian_filter(patch,(6,6,0)))*.85,0,1)
patch=np.concatenate((patch,patch[:,::-1]),axis=1)
patch=np.concatenate((patch,patch[::-1]),axis=0)
Image.fromarray(np.uint8(patch*255)).save(out/'vellum.png',optimize=True)
