package com.zwng.burploader;

import java.awt.Color;
import java.awt.Cursor;
import java.awt.Desktop;
import java.awt.Dimension;
import java.awt.event.ComponentAdapter;
import java.awt.event.ComponentEvent;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.io.BufferedReader;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.net.URI;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Properties;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;
import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JFrame;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.UIManager;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;

/** GUI / CLI front-end: launches Burp with the loader agent and shows generated license + activation tools. */
public class KeygenForm {
   private static JFrame frame;
   private static JButton btn_run;
   private static JTextField text_cmd;
   private static JTextField text_license_text;
   private static JTextArea text_license;
   private static JTextArea request;
   private static JTextArea response;
   private static JLabel label0_1;
   private static JPanel panel1;
   private static JPanel panel2;
   private static JPanel panel3;
   private static JCheckBox check_autorun;
   private static JCheckBox check_ignore;
   private static String latestVersion;
   private static final String LoaderPath;
   private static final String LoaderDir;
   private static final String ConfigFileName;

   static {
      try {
         String path = KeygenForm.class.getProtectionDomain().getCodeSource().getLocation().toURI().getPath();
         LoaderPath = System.getProperty("os.name").toLowerCase().startsWith("win") ? path.substring(1) : path;
      } catch (Exception e) {
         throw new RuntimeException(e);
      }
      LoaderDir = new File(LoaderPath).getParent();
      ConfigFileName = LoaderDir + File.separator + ".config.ini";
   }

   public static void main(String[] args) {
      System.out.println("[DBG] main START");
      try {
         UIManager.setLookAndFeel(UIManager.getSystemLookAndFeelClassName());
         trustAllHosts();
      } catch (Exception ignored) {
      }

      String licenseName = "Zwng";
      if (readProperty("auto_run") == null) {
         setProperty("auto_run", "0");
         setProperty("ignore", "0");
      }
      System.out.println("[DBG] auto_run=" + readProperty("auto_run"));

      for (int i = 0; i < args.length; i++) {
         switch (args[i]) {
            case "-a":
            case "-auto":
               setProperty("auto_run", flag(args, i));
               break;
            case "-i":
            case "-ignore":
               setProperty("ignore", flag(args, i));
               break;
            case "-n":
            case "-name":
               if (i + 1 < args.length) {
                  licenseName = args[++i];
               }
               break;
         }
      }
      System.out.println("[DBG] auto_run after args=" + readProperty("auto_run"));

      String[] cmd = buildCommand();
      String cmdStr = toCommandString(cmd);
      System.out.println("[DBG] cmdStr endsWith .jar= " + cmdStr.endsWith(".jar\" "));
      System.out.println("[DBG] shouldAutoRun=" + (cmdStr.endsWith(".jar\" ") && readProperty("auto_run").equals("1")));
      if (cmdStr.endsWith(".jar\" ") && readProperty("auto_run").equals("1")) {
         try {
            System.out.println("[DBG] launching Burp...");
            new ProcessBuilder(cmd).start();
            System.out.println("[DBG] Burp launched");
            if (readProperty("ignore").equals("1") || cmdStr.contains(latestVersion() + ".jar")) {
               System.out.println("[DBG] exiting (ignore=1 or latest version)");
               System.exit(0);
            }
         } catch (IOException e) {
            e.printStackTrace();
         }
      }

      System.out.println("[DBG] reaching buildUi");
      buildUi(cmdStr, licenseName);
      System.out.println("[DBG] buildUi done");
   }

   /** "-a"/"-i" accept an optional 0/1 argument; default is 1. */
   private static String flag(String[] args, int i) {
      if (i + 1 < args.length && args[i + 1].equals("0")) {
         return "0";
      }
      return "1";
   }

   private static void buildUi(String cmdStr, String licenseName) {
      panel1 = new JPanel();
      panel2 = new JPanel();
      panel3 = new JPanel();
      frame = new JFrame("BurpSuite Professional - By Zwng");
      btn_run = new JButton("Run");
      label0_1 = new JLabel("Checking the latest version of BurpSuite...");
      JLabel label1 = new JLabel("Loader Command:", JLabel.RIGHT);
      JLabel label2 = new JLabel("License Text:", JLabel.RIGHT);
      text_cmd = new JTextField(cmdStr);
      text_license_text = new JTextField("licensed to " + licenseName);
      text_license = new JTextArea(Keygen.generateLicense(text_license_text.getText()));
      request = new JTextArea();
      response = new JTextArea();
      check_autorun = new JCheckBox("Auto Run");
      check_ignore = new JCheckBox("Ignore Update");

      check_autorun.setBounds(150, 25, 120, 20);
      check_autorun.setSelected(readProperty("auto_run").equals("1"));
      check_autorun.addChangeListener(e -> setProperty("auto_run", check_autorun.isSelected() ? "1" : "0"));
      check_ignore.setBounds(270, 25, 160, 20);
      check_ignore.setSelected(readProperty("ignore").equals("1"));
      check_ignore.addChangeListener(e -> setProperty("ignore", check_ignore.isSelected() ? "1" : "0"));

      label0_1.setLocation(150, 5);
      label1.setBounds(5, 50, 140, 22);
      text_cmd.setLocation(150, 50);
      btn_run.setSize(60, 22);
      label2.setBounds(5, 77, 140, 22);
      text_license_text.setLocation(150, 77);
      panel1.setBorder(BorderFactory.createTitledBorder("License"));
      panel2.setBorder(BorderFactory.createTitledBorder("Activation Request"));
      panel3.setBorder(BorderFactory.createTitledBorder("Activation Response"));
      text_license.setLocation(10, 15);
      request.setLocation(10, 15);
      response.setLocation(10, 15);
      panel1.setLayout(null);
      panel2.setLayout(null);
      panel3.setLayout(null);
      frame.setLayout(null);
      frame.setMinimumSize(new Dimension(800, 500));
      frame.setLocationRelativeTo(null);
      frame.setDefaultCloseOperation(JFrame.EXIT_ON_CLOSE);
      frame.setBackground(Color.LIGHT_GRAY);
      frame.addComponentListener(new ComponentAdapter() {
         @Override
         public void componentResized(ComponentEvent e) {
            int h = frame.getHeight() - 150;
            int w = frame.getWidth();
            text_cmd.setSize(w - 235, 22);
            btn_run.setLocation(w - 80, 50);
            text_license_text.setSize(w - 170, 22);
            label0_1.setSize(w - 170, 20);
            text_license.setSize((w - 15) / 2 - 25, h / 2 - 25);
            request.setSize((w - 15) / 2 - 25, h / 2 - 25);
            response.setSize(w - 43, h / 2 - 25);
            panel1.setBounds(5, 104, (w - 15) / 2 - 5, h / 2);
            panel2.setBounds(3 + (w - 15) / 2, 104, (w - 15) / 2 - 5, h / 2);
            panel3.setBounds(5, 109 + h / 2, w - 23, h / 2);
         }
      });
      btn_run.addMouseListener(new MouseAdapter() {
         @Override
         public void mouseClicked(MouseEvent e) {
            try {
               Runtime.getRuntime().exec(buildCommand());
            } catch (IOException ex) {
               ex.printStackTrace();
            }
         }
      });
      text_license.setLineWrap(true);
      text_license.setEditable(false);
      text_license_text.setHorizontalAlignment(JTextField.LEFT);
      text_license.setBorder(BorderFactory.createLineBorder(Color.LIGHT_GRAY, 1));
      text_license_text.getDocument().addDocumentListener(new DocumentListener() {
         @Override
         public void insertUpdate(DocumentEvent e) {
            text_license.setText(Keygen.generateLicense(text_license_text.getText()));
         }

         @Override
         public void removeUpdate(DocumentEvent e) {
            text_license.setText(Keygen.generateLicense(text_license_text.getText()));
         }

         @Override
         public void changedUpdate(DocumentEvent e) {
            text_license.setText(Keygen.generateLicense(text_license_text.getText()));
         }
      });
      request.setLineWrap(true);
      request.setBorder(BorderFactory.createLineBorder(Color.LIGHT_GRAY, 1));
      request.getDocument().addDocumentListener(new DocumentListener() {
         @Override
         public void insertUpdate(DocumentEvent e) {
            response.setText(Keygen.generateActivation(request.getText()));
         }

         @Override
         public void removeUpdate(DocumentEvent e) {
            response.setText(Keygen.generateActivation(request.getText()));
         }

         @Override
         public void changedUpdate(DocumentEvent e) {
            response.setText(Keygen.generateActivation(request.getText()));
         }
      });
      response.setLineWrap(true);
      response.setBorder(BorderFactory.createLineBorder(Color.LIGHT_GRAY, 1));

      frame.add(check_autorun);
      frame.add(check_ignore);
      frame.add(btn_run);
      frame.add(label0_1);
      frame.add(label1);
      frame.add(label2);
      frame.add(panel1);
      frame.add(panel2);
      frame.add(panel3);
      frame.add(text_cmd);
      frame.add(text_license_text);
      panel1.add(text_license);
      panel2.add(request);
      panel3.add(response);

      if (text_cmd.getText().contains("burpsuite_jar_not_found.jar")) {
         btn_run.setEnabled(false);
         check_autorun.setSelected(false);
         check_autorun.setEnabled(false);
      }

      frame.setVisible(true);
      btn_run.setFocusable(false);

      latestVersion = latestVersion();
      if (latestVersion.isEmpty()) {
         label0_1.setText("Failed to check the latest version of BurpSuite");
      } else if (!cmdStr.contains(latestVersion + ".jar")) {
         label0_1.setText("Latest version:" + latestVersion + ". Click to download.");
         label0_1.setForeground(Color.BLUE);
         label0_1.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
         label0_1.addMouseListener(new MouseAdapter() {
            @Override
            public void mouseClicked(MouseEvent e) {
               try {
                  Desktop.getDesktop().browse(new URI("https://portswigger.net/burp/releases/download?product=desktop&type=Jar&version=" + latestVersion));
               } catch (Exception ignored) {
               }
            }
         });
         CopyHelper.addButton(frame, label0_1, latestVersion);
      } else {
         label0_1.setText("Your BurpSuite is already the latest version (" + latestVersion + ")");
         label0_1.setForeground(new Color(0, 100, 0));
      }
   }

   /** Builds the java command that launches Burp with the loader agent. */
   private static String[] buildCommand() {
      String javaPath = findJava();
      int javaVersion = javaVersion(javaPath);
      String burpPath = findBurpJar();

      ArrayList<String> cmd = new ArrayList<>();
      cmd.add(javaPath);
      if (javaVersion == 0) {
         return new String[]{"Cannot find java! Please put jdk in the same path with keygen."};
      }
      if (javaVersion == 16) {
         cmd.add("--illegal-access=permit");
      }
      if (javaVersion >= 17) {
         cmd.add("--add-opens=java.desktop/javax.swing=ALL-UNNAMED");
         cmd.add("--add-opens=java.base/java.lang=ALL-UNNAMED");
         cmd.add("--add-opens=java.base/jdk.internal.org.objectweb.asm=ALL-UNNAMED");
         cmd.add("--add-opens=java.base/jdk.internal.org.objectweb.asm.tree=ALL-UNNAMED");
         cmd.add("--add-opens=java.base/jdk.internal.org.objectweb.asm.Opcodes=ALL-UNNAMED");
      }
      if (javaVersion <= 8) {
         return new String[]{"Not support Java 8, please use old version!"};
      }

      cmd.add("-javaagent:" + LoaderPath);
      cmd.add("-noverify");
      cmd.add("-jar");
      cmd.add(burpPath);
      return cmd.toArray(new String[0]);
   }

   private static String toCommandString(String[] cmd) {
      StringBuilder sb = new StringBuilder();
      for (String arg : cmd) {
         sb.append('"').append(arg.replace("\"", "\\\"")).append("\" ");
      }
      return sb.toString();
   }

   /** Finds the newest burpsuite_*.jar next to this jar. */
   private static String findBurpJar() {
      String newest = "burpsuite_jar_not_found";
      long newestTime = 0;
      try {
         File file = new File(LoaderPath);
         String dir = file.isDirectory() ? file.getPath() : file.getParentFile().toString();
         try (DirectoryStream<Path> streams = Files.newDirectoryStream(Paths.get(dir), "burpsuite_*.jar")) {
            for (Path path : streams) {
               if (!Files.isDirectory(path) && newestTime < path.toFile().lastModified()) {
                  newestTime = path.toFile().lastModified();
                  newest = path.toString();
               }
            }
         }
      } catch (Throwable ignored) {
      }
      return newest;
   }

   private static int javaVersion(String javaPath) {
      try {
         Process proc = new ProcessBuilder(javaPath, "-version").start();
         BufferedReader err = new BufferedReader(new InputStreamReader(proc.getErrorStream()));
         String line;
         while ((line = err.readLine()) != null) {
            if (line.contains("version")) {
               String[] version = line.split("\"")[1].split("[.\\-]");
               return "1".equals(version[0]) ? Integer.parseInt(version[1]) : Integer.parseInt(version[0]);
            }
         }
         System.out.println("Warning: cannot get Java version of '" + javaPath + "'!");
      } catch (Exception e) {
         System.out.println("Warning: cannot get Java version of '" + javaPath + "'!");
      }
      return 0;
   }

   /** Locates a usable java executable next to this jar, falling back to the running JRE. */
   private static String findJava() {
      String[] paths = {
         LoaderDir + File.separator + "bin",
         LoaderDir + File.separator + "jre" + File.separator + "bin",
         LoaderDir + File.separator + "jdk" + File.separator + "bin",
         System.getProperty("java.home") + File.separator + "bin"
      };

      for (String dir : paths) {
         String found = verifyExecutable(dir + File.separator + "java");
         if (found == null) {
            found = verifyExecutable(dir + File.separator + "java.exe");
         }
         if (found != null) {
            return found;
         }

         try {
            for (String pattern : new String[]{"java[0-9]{1,2}", "java[0-9]{1,2}\\.exe"}) {
               for (Path path : Files.newDirectoryStream(Paths.get(dir), pattern)) {
                  if (!Files.isDirectory(path) && Files.isExecutable(path)) {
                     return path.toString();
                  }
               }
            }
         } catch (IOException ignored) {
         }
      }
      return null;
   }

   private static String verifyExecutable(String path) {
      File file = new File(path);
      if (!file.exists() || file.isDirectory()) return null;
      if (!file.canExecute()) {
         System.out.println("Warning: '" + file.getPath() + "' can not execute!");
         return null;
      }
      System.out.println("\u001b[32mSuccess\u001b[0m: '" + file.getPath() + "' can execute!");
      return file.getPath();
   }

   private static String readProperty(String key) {
      Properties properties = new Properties();
      File file = new File(ConfigFileName);
      try {
         file.createNewFile();
         try (InputStream in = Files.newInputStream(file.toPath())) {
            properties.load(in);
         }
      } catch (Exception e) {
         return "0";
      }
      return properties.getProperty(key);
   }

   private static void setProperty(String key, String value) {
      try {
         Properties properties = new Properties();
         try (InputStream in = Files.newInputStream(Paths.get(ConfigFileName))) {
            properties.load(in);
         }
         properties.setProperty(key, value);
         try (FileOutputStream out = new FileOutputStream(ConfigFileName, false)) {
            properties.store(out, "");
         }
      } catch (IOException ignored) {
      }
   }

   private static String httpGet(String url) {
      try {
         HttpsURLConnection https = (HttpsURLConnection) new URL(url).openConnection();
         https.connect();
         if (https.getResponseCode() == 200) {
            StringBuilder sb = new StringBuilder();
            try (BufferedReader br = new BufferedReader(new InputStreamReader(https.getInputStream(), StandardCharsets.UTF_8))) {
               String line;
               while ((line = br.readLine()) != null) {
                  sb.append(line).append("\r\n");
               }
            }
            return sb.toString();
         }
      } catch (Exception ignored) {
      }
      return "";
   }

   /** Returns the latest Burp version string from the PortSwigger releases API, or "" on failure. */
   private static String latestVersion() {
      String body = httpGet("https://portswigger.net/burp/releases/data?pageSize=5");
      int index = body.indexOf("\"BuildCategoryId\":\"desktop\",\"BuildCategoryPlatform\":\"Jar\"");
      if (index == -1) return "";
      index = body.indexOf("\"Version\":\"", index);
      if (index == -1) return "";
      index += 11;
      int end = body.indexOf('"', index);
      return end == -1 ? "" : body.substring(index, end);
   }

   private static void trustAllHosts() {
      TrustManager[] trustAll = {new X509TrustManager() {
         @Override
         public X509Certificate[] getAcceptedIssuers() {
            return new X509Certificate[0];
         }

         @Override
         public void checkClientTrusted(X509Certificate[] chain, String authType) {
         }

         @Override
         public void checkServerTrusted(X509Certificate[] chain, String authType) {
         }
      }};
      try {
         SSLContext sc = SSLContext.getInstance("TLS");
         sc.init(null, trustAll, new SecureRandom());
         HttpsURLConnection.setDefaultSSLSocketFactory(sc.getSocketFactory());
      } catch (Exception e) {
         e.printStackTrace();
      }
   }
}