package com.zwng.burploader;

import java.lang.instrument.ClassFileTransformer;
import java.lang.instrument.Instrumentation;
import java.security.ProtectionDomain;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.IntInsnNode;
import org.objectweb.asm.tree.JumpInsnNode;
import org.objectweb.asm.tree.LabelNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.TypeInsnNode;
import org.objectweb.asm.tree.VarInsnNode;

/**
 * Java agent that patches Burp Suite classes at load time:
 * - java/math/BigInteger: fast-path for the known RSA modulus (bigint_patch)
 * - feign/okhttp/OkHttpClient: fake LicenseSpring responses for Bounty (bounty_patch)
 * - large burp/* license-check methods: replace body (burp_patch1) or force-exit loops (burp_patch2)
 */
public class Loader implements ClassFileTransformer {

   public static void premain(String agentArgs, Instrumentation inst) {
      inst.addTransformer(new Loader());
   }

   @Override
   public byte[] transform(ClassLoader loader, String className, Class<?> beingRedefined, ProtectionDomain domain, byte[] classBytes) {
      try {
         return doTransform(className, classBytes);
      } catch (Throwable e) {
         // A failed patch must never break Burp startup; just leave the class unpatched.
         System.err.println("[zwng-loader] patch failed for " + className + ": " + e);
         return null;
      }
   }

   private byte[] doTransform(String className, byte[] classBytes) {
      byte[] result = patchBigInteger(className, classBytes);
      if (result != null) return result;

      result = patchBounty(className, classBytes);
      if (result != null) return result;

      result = patchLicenseCheck(className, classBytes);
      return result != null ? result : patchLicenseLoop(className, classBytes);
   }

   /** Replaces the body of large license-check methods in burp/* classes with a call to Filter.BurpFilter. */
   private byte[] patchLicenseCheck(String className, byte[] classBytes) {
      if (!className.startsWith("burp/") || classBytes.length <= 110000) return null;

      ClassReader cr = new ClassReader(classBytes);
      ClassNode cn = new ClassNode();
      cr.accept(cn, 0);

      for (MethodNode method : cn.methods) {
         if (method.desc.equals("([Ljava/lang/Object;Ljava/lang/Object;)V") && method.instructions.size() > 20000) {
            InsnList insnList = method.instructions;
            insnList.clear();
            insnList.add(new VarInsnNode(Opcodes.ALOAD, 0));
            insnList.add(new MethodInsnNode(Opcodes.INVOKESTATIC, "com/zwng/burploader/Filter", "BurpFilter", "([Ljava/lang/Object;)V", false));
            insnList.add(new InsnNode(Opcodes.RETURN));
            method.exceptions.clear();
            method.tryCatchBlocks.clear();
         }
      }

      ClassWriter writer = new ClassWriter(ClassWriter.COMPUTE_FRAMES);
      cn.accept(writer);
      return writer.toByteArray();
   }

   /** Forces the two exception-handler jumps in large burp/* methods to unconditionally return. */
   private byte[] patchLicenseLoop(String className, byte[] classBytes) {
      if (!className.startsWith("burp/") || classBytes.length < 110000) return null;

      ClassReader cr = new ClassReader(classBytes);
      ClassNode cn = new ClassNode();
      cr.accept(cn, 0);

      for (MethodNode method : cn.methods) {
         if (method.desc.equals("([Ljava/lang/Object;Ljava/lang/Object;)V") && method.instructions.size() > 20000) {
            InsnList insnList = method.instructions;
            int newIfs = 0;
            for (int i = insnList.size() - 1; i > 0; i--) {
               if (insnList.get(i) instanceof TypeInsnNode) {
                  TypeInsnNode typeInsn = (TypeInsnNode) insnList.get(i);
                  if (typeInsn.getOpcode() == Opcodes.NEW && "java/lang/Exception".equals(typeInsn.desc)) {
                     if (++newIfs == 2) {
                        for (int k = 0; k < 6; k++) {
                           if (insnList.get(i - k) instanceof JumpInsnNode) {
                              JumpInsnNode jump = (JumpInsnNode) insnList.get(i - k);
                              insnList.insert(jump, new JumpInsnNode(Opcodes.GOTO, jump.label));
                           }
                        }
                     }
                  }
               }
            }
         }
      }

      ClassWriter writer = new ClassWriter(ClassWriter.COMPUTE_FRAMES);
      cn.accept(writer);
      return writer.toByteArray();
   }

   /** Injects a fake LicenseSpring response into feign/okhttp/OkHttpClient.toFeignResponse. */
   private byte[] patchBounty(String className, byte[] classBytes) {
      if (!"feign/okhttp/OkHttpClient".equals(className)) return null;

      ClassReader cr = new ClassReader(classBytes);
      ClassNode cn = new ClassNode();
      cr.accept(cn, 0);

      for (MethodNode method : cn.methods) {
         if (!"toFeignResponse".equals(method.name) || !"(Lokhttp3/Response;Lfeign/Request;)Lfeign/Response;".equals(method.desc)) continue;

         for (AbstractInsnNode insn : method.instructions.toArray()) {
            if (insn instanceof MethodInsnNode
                  && ((MethodInsnNode) insn).owner.equals("feign/Response$Builder")
                  && ((MethodInsnNode) insn).name.equals("build")
                  && ((MethodInsnNode) insn).desc.equals("()Lfeign/Response;")) {
               InsnList injected = new InsnList();
               LabelNode outLabel = new LabelNode();
               injected.add(new VarInsnNode(Opcodes.ALOAD, 1));
               injected.add(new MethodInsnNode(Opcodes.INVOKEVIRTUAL, "feign/Request", "url", "()Ljava/lang/String;", false));
               injected.add(new VarInsnNode(Opcodes.ALOAD, 1));
               injected.add(new VarInsnNode(Opcodes.ALOAD, 1));
               injected.add(new MethodInsnNode(Opcodes.INVOKEVIRTUAL, "feign/Request", "body", "()[B", false));
               injected.add(new MethodInsnNode(Opcodes.INVOKESTATIC, "com/zwng/burploader/Filter", "BountyFilter", "(Ljava/lang/String;[B)[B", false));
               injected.add(new VarInsnNode(Opcodes.ASTORE, 2));
               injected.add(new VarInsnNode(Opcodes.ALOAD, 2));
               injected.add(new JumpInsnNode(Opcodes.IFNULL, outLabel));
               injected.add(new VarInsnNode(Opcodes.ALOAD, 2));
               injected.add(new MethodInsnNode(Opcodes.INVOKEVIRTUAL, "feign/Response$Builder", "body", "([B)Lfeign/Response$Builder;", false));
               injected.add(new IntInsnNode(Opcodes.SIPUSH, 200));
               injected.add(new MethodInsnNode(Opcodes.INVOKEVIRTUAL, "feign/Response$Builder", "status", "(I)Lfeign/Response$Builder;", false));
               injected.add(outLabel);
               method.instructions.insertBefore(insn, injected);
            }
         }
      }

      ClassWriter writer = new ClassWriter(ClassWriter.COMPUTE_FRAMES);
      cn.accept(writer);
      return writer.toByteArray();
   }

   /** Speeds up BigInteger.oddModPow by skipping the expensive modpow for the known RSA modulus. */
   private byte[] patchBigInteger(String className, byte[] classBytes) {
      if (!"java/math/BigInteger".equals(className)) return null;

      ClassReader reader = new ClassReader(classBytes);
      ClassNode node = new ClassNode();
      reader.accept(node, 0);

      for (MethodNode method : node.methods) {
         if (!"oddModPow".equals(method.name) || !"(Ljava/math/BigInteger;Ljava/math/BigInteger;)Ljava/math/BigInteger;".equals(method.desc)) continue;

         InsnList injected = new InsnList();
         LabelNode skip = new LabelNode();
         injected.add(new LdcInsnNode("784494550650629402578318812038873246103062429392765900863679692401515917483288444551360396993891243581323776031174104716520618196517054075399181152805062167863399993397788108526062574442957397380276947009110814837620187732300913174633871838721345699310979475106228455540662931554176848428161559382213664590949585029191542943085957823265503304336742766067624625736735254354398945046006311244707353417137449868938968730226771591246625865947893595622114503547108373009472960599444147060111971350419883686667465293379976619008764355965580465504280432683151160078556566540083447715822702727667177022111431814347374423107231482768994558297231501807470318213348545623616323683043933536716592761352026200587983508688675808140761791235890894421345168268944272003766511723863509248901907706583412647586304919169213119463168988654772466925970559627610723088498856098005959331457878486945150019623509488580895386399262569844097131075786500942530443065538693113151751368621487717116172049865065084334155464496258411943450302953590604940950912787049251686884076034812543594664806687830000981320979025230888404872529342183959392375396232582878580953197200612251616917416861184388805361800660771481139764435258505831114252491932487115517415875364419"));
         injected.add(new VarInsnNode(Opcodes.ALOAD, 2));
         injected.add(new MethodInsnNode(Opcodes.INVOKEVIRTUAL, "java/math/BigInteger", "toString", "()Ljava/lang/String;", false));
         injected.add(new MethodInsnNode(Opcodes.INVOKEVIRTUAL, "java/lang/String", "equals", "(Ljava/lang/Object;)Z", false));
         injected.add(new JumpInsnNode(Opcodes.IFEQ, skip));
         injected.add(new TypeInsnNode(Opcodes.NEW, "java/math/BigInteger"));
         injected.add(new InsnNode(Opcodes.DUP));
         injected.add(new LdcInsnNode("772466485993532616265602004787593990571998354762769517556824947462364733846988896764791786418284048308408035898123800088385145599914482866982121337242267111996730589833008965586904619624210600143815034555107626281306790690247380277401223658213686836260051740513369525229945146545746232288644834011082272373923840674183841152721282934896147636659685196110193170859036230613942473057350558696079781329724723538612065451271117946653171891463701206005132474249143377280956637274812017722966962038177658826682928177419967120615723412715280627140352666513761887655683881127941062521608622150057375302773817128043341551104335925307524362463158532014345920401529131689972511711145366384313357331219918007902162272947810092434401421074436297130543420857679173250879221703239461167245128718027210585470097741338476167664231386224393829173753597329684981549442031004886309176804274536524421269896699613148427017011648805968328213879561704664823249805341430850708344955922886822191380206543393525391519722222586339612770531074577303349625790208047047035933996137831086461496793235410445769659982355567180073509405077094784975713575937671560399734544873967339281900443458904052345698752817504449813508664835247206727493828740500751727305948870197"));
         injected.add(new MethodInsnNode(Opcodes.INVOKESPECIAL, "java/math/BigInteger", "<init>", "(Ljava/lang/String;)V", false));
         injected.add(new VarInsnNode(Opcodes.ASTORE, 2));
         injected.add(skip);
         method.instructions.insert(injected);

         ClassWriter writer = new ClassWriter(ClassWriter.COMPUTE_FRAMES);
         node.accept(writer);
         return writer.toByteArray();
      }

      return null;
   }
}