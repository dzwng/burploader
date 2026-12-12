# Burp Suite Professional Activation

Compiled with Java 25.

1. Download the Burp Suite Professional JAR file from `https://portswigger.net/burp/releases`.
2. Place `burploader.jar` in the same directory as `burpsuite_desktop_vx.x.x.jar`.
3. Run the following command for the initial setup (Keygen GUI):

   ```bash
   java -jar burploader.jar
   ```

4. For subsequent launches, use the following command:

   ```bash
   java -jar burploader.jar -a 1
   ```

5. (Optional)
  
   Ignore update
   ```bash
   java -jar burploader.jar -i 1
   ```
   
   Show Keygen GUI
   ```bash
   java -jar burploader.jar -a 0
   ```

# Uninstalling

1. Remove the Burp Suite configuration directories:

   ```bash
   rm -rf ~/.java/.userPrefs/burp
   rm -rf ~/.BurpSuite
   ```

2. Remove `.config.ini` from the directory containing `burploader.jar` and `burpsuite_desktop_vx.x.x.jar`:

   ```bash
   rm .config.ini
   ```

# Rebuilding

1. Download the ASM 9.8 dependencies (skip downloads if the files already exist):

   ```bash
   [ -f asm-9.8.jar ]      || curl -fLO https://repo1.maven.org/maven2/org/ow2/asm/asm/9.8/asm-9.8.jar
   [ -f asm-tree-9.8.jar ] || curl -fLO https://repo1.maven.org/maven2/org/ow2/asm/asm-tree/9.8/asm-tree-9.8.jar
   ```

2. Run the build script:

   ```bash
   ./build.sh
   ```
