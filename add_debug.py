#!/usr/bin/env python3
"""Add debug prints to ectf_edwards_to_u_shared_batch"""
import re

path = "Signal/signal-additive-benchmark-party.cpp"
with open(path, 'r') as f:
    content = f.read()

# Replace the owner loop with more detailed debug output
old_loop = '''    for (int owner = 0; owner < 3; ++owner)
    {
        cerr << "[dbg" << P.my_num() << "] owner " << owner << " loop" << endl;
        for (const auto& point : local_points)
        {
            if (P.my_num() == owner)
            {
                set.input.add_mine(point.first);
                set.input.add_mine(point.second);
            }
            else
            {
                set.input.add_other(owner);
                set.input.add_other(owner);
            }
        }
    }'''

new_loop = '''    for (int owner = 0; owner < 3; ++owner)
    {
        cerr << "[dbg" << P.my_num() << "] owner " << owner << " start" << endl;
        for (size_t pi = 0; pi < local_points.size(); ++pi)
        {
            const auto& point = local_points[pi];
            if (P.my_num() == owner)
            {
                set.input.add_mine(point.first);
                set.input.add_mine(point.second);
            }
            else
            {
                set.input.add_other(owner);
                set.input.add_other(owner);
            }
        }
        cerr << "[dbg" << P.my_num() << "] owner " << owner << " done" << endl;
    }'''

if old_loop in content:
    content = content.replace(old_loop, new_loop)
    print("Replaced owner loop")
else:
    print("ERROR: old_loop not found!")
    # Try to find partial match
    for line in old_loop.split('\n'):
        line = line.strip()
        if line and line not in content:
            print(f"  Missing line: {line}")

# Also wrap the entire function body in try-catch
old_exchange = '    cerr << "[ectf:" << P.my_num() << "] input exchange" << endl;\n    set.input.exchange();'
new_exchange = '    cerr << "[ectf:" << P.my_num() << "] input exchange" << endl;\n    try { set.input.exchange(); } catch (const std::exception& e) { cerr << "[ectf:" << P.my_num() << "] exchange EXCEPTION: " << e.what() << endl; throw; }\n    cerr << "[ectf:" << P.my_num() << "] input exchange done" << endl;'

if old_exchange in content:
    content = content.replace(old_exchange, new_exchange)
    print("Replaced exchange call")
else:
    print("ERROR: old_exchange not found!")

with open(path, 'w') as f:
    f.write(content)
print("File written successfully")
