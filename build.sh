#!/usr/bin/env bash
# Builds burploader.jar from source. Requires: JDK 17+ (javac/jar), and the
# two ASM jars in this directory (compile classpath + bundled into the output).
set -euo pipefail
cd "$(dirname "$0")"

rm -rf build
mkdir -p build/classes build/tmp

# Unpack ASM so its classes are bundled into the final jar (JDK-only, no unzip needed)
(cd build/tmp && jar xf ../../asm-9.8.jar && jar xf ../../asm-tree-9.8.jar)
mv build/tmp/org build/classes/
rm -rf build/tmp

# Compile
javac --release 17 -cp "asm-9.8.jar:asm-tree-9.8.jar" -d build/classes source/com/zwng/burploader/*.java

# Manifest + jar
printf 'Main-Class: com.zwng.burploader.KeygenForm\nPremain-Class: com.zwng.burploader.Loader\n' > build/manifest.txt
rm -f burploader.jar
jar --create --file burploader.jar --manifest build/manifest.txt -C build/classes .

echo "Built burploader.jar:"
unzip -p burploader.jar META-INF/MANIFEST.MF