"""exedit's 3D object transform, re-implemented for comparison against emulation.

Every drawn object goes through the same vertex routine (`0x1007d430`, called
from `table[0x34]` = `0x1004c200`), and every group control through the same
matrix builders (`0x1007eb50` reset / `0x1007ed00` compose-parent). The rules
were pinned down by running the real bytes under Unicorn (inspect/group/
verify_matrix.py, verify_vertex_transform.py); this module is the reference
those scripts diff against, so it states the conventions once:

  * Angles are **Q16 turns** (65536 = 360 deg), masked to 16 bits before use:
    `rad = (a & 0xffff) * 2*pi/65536`.
  * Rotation is `R = Rx(rx) @ Ry(ry) @ Rz(rz)` acting on column vectors, i.e.
    a point is turned about Z first, then Y, then X. Each factor is the plain
    right-handed matrix with a *positive* angle; with screen y pointing down,
    positive Z rotation is clockwise on screen.
  * Scale is Q16 (65536 = 100%) and is folded into the matrix: `M = R * s/65536`.
  * Positions are Q12 pixels (4096 = 1 px).
  * A group transform is `p_world = M @ p + t`. Composing a parent onto the
    current one gives `M' = Mp @ M`, `t' = trunc(Mp @ t + tp)`,
    `s' = trunc(s * (sp/65536))` - inner group first, parents applied outside.

As a library:

    from tools.transform3d import group_matrix, compose, vertex_2d
    g = group_matrix(x, y, z, rx, ry, rz, s)        # (M, t, s)
    g = compose(parent_params, g)
"""

import math

Q16_RAD = 2 * math.pi / 65536


def _rx(a):
    c, s = math.cos(a), math.sin(a)
    return [[1.0, 0.0, 0.0], [0.0, c, -s], [0.0, s, c]]


def _ry(a):
    c, s = math.cos(a), math.sin(a)
    return [[c, 0.0, s], [0.0, 1.0, 0.0], [-s, 0.0, c]]


def _rz(a):
    c, s = math.cos(a), math.sin(a)
    return [[c, -s, 0.0], [s, c, 0.0], [0.0, 0.0, 1.0]]


def matmul(a, b):
    return [[sum(a[i][k] * b[k][j] for k in range(3)) for j in range(3)] for i in range(3)]


def matvec(m, v):
    return [m[i][0] * v[0] + m[i][1] * v[1] + m[i][2] * v[2] for i in range(3)]


def rotation(rx: int, ry: int, rz: int, scale: int = 0x10000):
    """`Rx @ Ry @ Rz * scale/65536` for Q16 angles (masked to 16 bits)."""
    r = matmul(matmul(_rx((rx & 0xFFFF) * Q16_RAD), _ry((ry & 0xFFFF) * Q16_RAD)),
               _rz((rz & 0xFFFF) * Q16_RAD))
    k = scale / 65536
    return [[v * k for v in row] for row in r]


def group_matrix(x, y, z, rx, ry, rz, s):
    """What `0x1007eb50(x, y, z, rx, ry, rz, s)` leaves in the globals:
    (3x3 matrix at 0x101ec740, translation at 0x101e9ed4/ed0/ed8, scale at 0x101ec880)."""
    return rotation(rx, ry, rz, s), [x, y, z], s


def compose(parent, current):
    """`0x1007ed00(*parent)` applied on top of `current` = (M, t, s).

    The translation is summed in the order the x87 code does it,
    `((m02*z + m01*y) + m00*x) + tp`, then truncated toward zero (`_ftol`).
    """
    px, py, pz, prx, pry, prz, ps = parent
    mp = rotation(prx, pry, prz, ps)
    m, t, s = current
    nt = [int(((mp[i][2] * t[2] + mp[i][1] * t[1]) + mp[i][0] * t[0]) + (px, py, pz)[i]) for i in range(3)]
    return matmul(mp, m), nt, int(s * (ps / 65536))


def chain(params_inner_to_outer):
    """Reset with the innermost group, then compose each parent outward -
    exactly the sequence `0x1005a120` issues."""
    g = group_matrix(*params_inner_to_outer[0])
    for p in params_inner_to_outer[1:]:
        g = compose(p, g)
    return g


def vertex_2d(corner, rot, pos, group=None, *, center=(0, 0), d=0x400000, zmin=0):
    """One vertex through the non-camera branch of `0x1007d430`, to Q12 screen coords.

    corner : (x, y, z) relative to the object's centre, Q12 (already scaled)
    rot    : the object's own (rx, ry, rz), Q16
    pos    : the object's (x, y, z), Q12, relative to the screen centre
    group  : None, or (M, t, s) from group_matrix/compose
    center : (w<<11, h<<11) written by `0x1007e610`
    d      : focal length `[0x101ec848]` (0x400000 = 1024 px); 0 = no perspective
    zmin   : near clamp `[0x101ec72c]`

    Without a group, the object's x/y stay *outside* the perspective division:
    the object is scaled about its own position. Under a group, the object's
    position is pushed through the group matrix together with its corners and
    the projection origin becomes the group's x/y - so the perspective centre
    is the group origin.
    """
    p = matvec(rotation(*rot), corner)
    if group is None:
        p[2] += pos[2]
        ox, oy = pos[0], pos[1]
    else:
        m, t, _ = group
        p = matvec(m, [p[0] + pos[0], p[1] + pos[1], p[2] + pos[2]])
        p[2] += t[2]
        ox, oy = t[0], t[1]
    ox += center[0]
    oy += center[1]
    if not d:
        return int(ox + p[0]), int(oy + p[1])
    zd = p[2] + d
    k = d / (zd if zd >= zmin else zmin)
    return int(ox + k * p[0]), int(oy + k * p[1])
