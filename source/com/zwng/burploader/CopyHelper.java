package com.zwng.burploader;

import java.awt.Toolkit;
import java.awt.datatransfer.StringSelection;
import java.awt.event.ActionEvent;
import java.awt.event.ActionListener;
import javax.swing.JButton;
import javax.swing.JFrame;
import javax.swing.JLabel;
import javax.swing.JLayeredPane;

/** Adds a "Copy Link" button next to a label that copies the Burp download URL to the clipboard. */
public class CopyHelper {
   public static void addButton(JFrame frame, JLabel label, String version) {
      try {
         JButton button = new JButton("Copy Link");
         button.setBounds(460, 5, 120, 20);
         button.setFocusable(false);
         button.addActionListener(new ActionListener() {
            @Override
            public void actionPerformed(ActionEvent e) {
               String url = "https://portswigger.net/burp/releases/download?product=desktop&type=Jar&version=" + version;
               Toolkit.getDefaultToolkit().getSystemClipboard().setContents(new StringSelection(url), null);
            }
         });
         frame.getLayeredPane().add(button, JLayeredPane.PALETTE_LAYER);
         frame.revalidate();
         frame.repaint();
      } catch (Exception e) {
         e.printStackTrace();
      }
   }
}