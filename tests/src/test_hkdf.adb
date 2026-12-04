with Ada.Unchecked_Deallocation;
with Ada.Command_Line;
with Ada.Text_IO;
with System.Storage_Elements;
with HKDF_SHA256;
with HKDF;
with HMAC_SHA256;

--  RFC 5869 Appendix A test vectors + boundary cases for HKDF-SHA-256.

procedure Test_HKDF is

   use Ada.Text_IO;
   use System.Storage_Elements;

   Pass_Count : Natural := 0;
   Fail_Count : Natural := 0;

   function To_Hex (V : Storage_Array) return String is
      Hex : constant array (0 .. 15) of Character :=
        "0123456789abcdef";
      Result : String (1 .. V'Length * 2);
      Idx    : Positive := 1;
   begin
      for E of V loop
         Result (Idx)     := Hex (Natural (E / 16));
         Result (Idx + 1) := Hex (Natural (E mod 16));
         Idx := Idx + 2;
      end loop;
      return Result;
   end To_Hex;

   procedure Check (Name     : String;
                    Got      : Storage_Array;
                    Expected : Storage_Array) is
   begin
      if Got = Expected then
         Put_Line ("  PASS: " & Name);
         Pass_Count := Pass_Count + 1;
      else
         Put_Line ("  FAIL: " & Name);
         Put_Line ("    expected: " & To_Hex (Expected));
         Put_Line ("    got:      " & To_Hex (Got));
         Fail_Count := Fail_Count + 1;
      end if;
   end Check;

   --  ---------------------------------------------------------------
   --  Test Case 1 (RFC 5869 A.1)
   --  ---------------------------------------------------------------
   procedure Test_Case_1 is
      IKM : constant Storage_Array (1 .. 22) :=
        [16#0b#, 16#0b#, 16#0b#, 16#0b#, 16#0b#, 16#0b#, 16#0b#,
         16#0b#, 16#0b#, 16#0b#, 16#0b#, 16#0b#, 16#0b#, 16#0b#,
         16#0b#, 16#0b#, 16#0b#, 16#0b#, 16#0b#, 16#0b#, 16#0b#,
         16#0b#];

      Salt : constant Storage_Array (1 .. 13) :=
        [16#00#, 16#01#, 16#02#, 16#03#, 16#04#, 16#05#, 16#06#,
         16#07#, 16#08#, 16#09#, 16#0a#, 16#0b#, 16#0c#];

      Info : constant Storage_Array (1 .. 10) :=
        [16#f0#, 16#f1#, 16#f2#, 16#f3#, 16#f4#, 16#f5#, 16#f6#,
         16#f7#, 16#f8#, 16#f9#];

      Expected_PRK : constant Storage_Array (1 .. 32) :=
        [16#07#, 16#77#, 16#09#, 16#36#, 16#2c#, 16#2e#, 16#32#,
         16#df#, 16#0d#, 16#dc#, 16#3f#, 16#0d#, 16#c4#, 16#7b#,
         16#ba#, 16#63#, 16#90#, 16#b6#, 16#c7#, 16#3b#, 16#b5#,
         16#0f#, 16#9c#, 16#31#, 16#22#, 16#ec#, 16#84#, 16#4a#,
         16#d7#, 16#c2#, 16#b3#, 16#e5#];

      Expected_OKM : constant Storage_Array (1 .. 42) :=
        [16#3c#, 16#b2#, 16#5f#, 16#25#, 16#fa#, 16#ac#, 16#d5#,
         16#7a#, 16#90#, 16#43#, 16#4f#, 16#64#, 16#d0#, 16#36#,
         16#2f#, 16#2a#, 16#2d#, 16#2d#, 16#0a#, 16#90#, 16#cf#,
         16#1a#, 16#5a#, 16#4c#, 16#5d#, 16#b0#, 16#2d#, 16#56#,
         16#ec#, 16#c4#, 16#c5#, 16#bf#, 16#34#, 16#00#, 16#72#,
         16#08#, 16#d5#, 16#b8#, 16#87#, 16#18#, 16#58#, 16#65#];

      PRK : HKDF_SHA256.PRK_Type;
      OKM : Storage_Array (1 .. 42);
   begin
      Put_Line ("Test Case 1 (RFC 5869 A.1):");
      HKDF_SHA256.Extract (Salt, IKM, PRK);
      Check ("Extract", PRK, Expected_PRK);
      HKDF_SHA256.Expand (PRK, Info, OKM);
      Check ("Expand", OKM, Expected_OKM);
   end Test_Case_1;

   --  ---------------------------------------------------------------
   --  Test Case 2 (RFC 5869 A.2) — longer inputs, L=82
   --  ---------------------------------------------------------------
   procedure Test_Case_2 is
      IKM : constant Storage_Array (1 .. 80) :=
        [16#00#, 16#01#, 16#02#, 16#03#, 16#04#, 16#05#, 16#06#,
         16#07#, 16#08#, 16#09#, 16#0a#, 16#0b#, 16#0c#, 16#0d#,
         16#0e#, 16#0f#, 16#10#, 16#11#, 16#12#, 16#13#, 16#14#,
         16#15#, 16#16#, 16#17#, 16#18#, 16#19#, 16#1a#, 16#1b#,
         16#1c#, 16#1d#, 16#1e#, 16#1f#, 16#20#, 16#21#, 16#22#,
         16#23#, 16#24#, 16#25#, 16#26#, 16#27#, 16#28#, 16#29#,
         16#2a#, 16#2b#, 16#2c#, 16#2d#, 16#2e#, 16#2f#, 16#30#,
         16#31#, 16#32#, 16#33#, 16#34#, 16#35#, 16#36#, 16#37#,
         16#38#, 16#39#, 16#3a#, 16#3b#, 16#3c#, 16#3d#, 16#3e#,
         16#3f#, 16#40#, 16#41#, 16#42#, 16#43#, 16#44#, 16#45#,
         16#46#, 16#47#, 16#48#, 16#49#, 16#4a#, 16#4b#, 16#4c#,
         16#4d#, 16#4e#, 16#4f#];

      Salt : constant Storage_Array (1 .. 80) :=
        [16#60#, 16#61#, 16#62#, 16#63#, 16#64#, 16#65#, 16#66#,
         16#67#, 16#68#, 16#69#, 16#6a#, 16#6b#, 16#6c#, 16#6d#,
         16#6e#, 16#6f#, 16#70#, 16#71#, 16#72#, 16#73#, 16#74#,
         16#75#, 16#76#, 16#77#, 16#78#, 16#79#, 16#7a#, 16#7b#,
         16#7c#, 16#7d#, 16#7e#, 16#7f#, 16#80#, 16#81#, 16#82#,
         16#83#, 16#84#, 16#85#, 16#86#, 16#87#, 16#88#, 16#89#,
         16#8a#, 16#8b#, 16#8c#, 16#8d#, 16#8e#, 16#8f#, 16#90#,
         16#91#, 16#92#, 16#93#, 16#94#, 16#95#, 16#96#, 16#97#,
         16#98#, 16#99#, 16#9a#, 16#9b#, 16#9c#, 16#9d#, 16#9e#,
         16#9f#, 16#a0#, 16#a1#, 16#a2#, 16#a3#, 16#a4#, 16#a5#,
         16#a6#, 16#a7#, 16#a8#, 16#a9#, 16#aa#, 16#ab#, 16#ac#,
         16#ad#, 16#ae#, 16#af#];

      Info : constant Storage_Array (1 .. 80) :=
        [16#b0#, 16#b1#, 16#b2#, 16#b3#, 16#b4#, 16#b5#, 16#b6#,
         16#b7#, 16#b8#, 16#b9#, 16#ba#, 16#bb#, 16#bc#, 16#bd#,
         16#be#, 16#bf#, 16#c0#, 16#c1#, 16#c2#, 16#c3#, 16#c4#,
         16#c5#, 16#c6#, 16#c7#, 16#c8#, 16#c9#, 16#ca#, 16#cb#,
         16#cc#, 16#cd#, 16#ce#, 16#cf#, 16#d0#, 16#d1#, 16#d2#,
         16#d3#, 16#d4#, 16#d5#, 16#d6#, 16#d7#, 16#d8#, 16#d9#,
         16#da#, 16#db#, 16#dc#, 16#dd#, 16#de#, 16#df#, 16#e0#,
         16#e1#, 16#e2#, 16#e3#, 16#e4#, 16#e5#, 16#e6#, 16#e7#,
         16#e8#, 16#e9#, 16#ea#, 16#eb#, 16#ec#, 16#ed#, 16#ee#,
         16#ef#, 16#f0#, 16#f1#, 16#f2#, 16#f3#, 16#f4#, 16#f5#,
         16#f6#, 16#f7#, 16#f8#, 16#f9#, 16#fa#, 16#fb#, 16#fc#,
         16#fd#, 16#fe#, 16#ff#];

      Expected_PRK : constant Storage_Array (1 .. 32) :=
        [16#06#, 16#a6#, 16#b8#, 16#8c#, 16#58#, 16#53#, 16#36#,
         16#1a#, 16#06#, 16#10#, 16#4c#, 16#9c#, 16#eb#, 16#35#,
         16#b4#, 16#5c#, 16#ef#, 16#76#, 16#00#, 16#14#, 16#90#,
         16#46#, 16#71#, 16#01#, 16#4a#, 16#19#, 16#3f#, 16#40#,
         16#c1#, 16#5f#, 16#c2#, 16#44#];

      Expected_OKM : constant Storage_Array (1 .. 82) :=
        [16#b1#, 16#1e#, 16#39#, 16#8d#, 16#c8#, 16#03#, 16#27#,
         16#a1#, 16#c8#, 16#e7#, 16#f7#, 16#8c#, 16#59#, 16#6a#,
         16#49#, 16#34#, 16#4f#, 16#01#, 16#2e#, 16#da#, 16#2d#,
         16#4e#, 16#fa#, 16#d8#, 16#a0#, 16#50#, 16#cc#, 16#4c#,
         16#19#, 16#af#, 16#a9#, 16#7c#, 16#59#, 16#04#, 16#5a#,
         16#99#, 16#ca#, 16#c7#, 16#82#, 16#72#, 16#71#, 16#cb#,
         16#41#, 16#c6#, 16#5e#, 16#59#, 16#0e#, 16#09#, 16#da#,
         16#32#, 16#75#, 16#60#, 16#0c#, 16#2f#, 16#09#, 16#b8#,
         16#36#, 16#77#, 16#93#, 16#a9#, 16#ac#, 16#a3#, 16#db#,
         16#71#, 16#cc#, 16#30#, 16#c5#, 16#81#, 16#79#, 16#ec#,
         16#3e#, 16#87#, 16#c1#, 16#4c#, 16#01#, 16#d5#, 16#c1#,
         16#f3#, 16#43#, 16#4f#, 16#1d#, 16#87#];

      PRK : HKDF_SHA256.PRK_Type;
      OKM : Storage_Array (1 .. 82);
   begin
      Put_Line ("Test Case 2 (RFC 5869 A.2):");
      HKDF_SHA256.Extract (Salt, IKM, PRK);
      Check ("Extract", PRK, Expected_PRK);
      HKDF_SHA256.Expand (PRK, Info, OKM);
      Check ("Expand", OKM, Expected_OKM);
   end Test_Case_2;

   --  ---------------------------------------------------------------
   --  Test Case 3 (RFC 5869 A.3) — empty salt and info
   --  ---------------------------------------------------------------
   procedure Test_Case_3 is
      IKM : constant Storage_Array (1 .. 22) :=
        [16#0b#, 16#0b#, 16#0b#, 16#0b#, 16#0b#, 16#0b#, 16#0b#,
         16#0b#, 16#0b#, 16#0b#, 16#0b#, 16#0b#, 16#0b#, 16#0b#,
         16#0b#, 16#0b#, 16#0b#, 16#0b#, 16#0b#, 16#0b#, 16#0b#,
         16#0b#];

      Empty : constant Storage_Array (1 .. 0) :=
        [others => 0];

      Expected_PRK : constant Storage_Array (1 .. 32) :=
        [16#19#, 16#ef#, 16#24#, 16#a3#, 16#2c#, 16#71#, 16#7b#,
         16#16#, 16#7f#, 16#33#, 16#a9#, 16#1d#, 16#6f#, 16#64#,
         16#8b#, 16#df#, 16#96#, 16#59#, 16#67#, 16#76#, 16#af#,
         16#db#, 16#63#, 16#77#, 16#ac#, 16#43#, 16#4c#, 16#1c#,
         16#29#, 16#3c#, 16#cb#, 16#04#];

      Expected_OKM : constant Storage_Array (1 .. 42) :=
        [16#8d#, 16#a4#, 16#e7#, 16#75#, 16#a5#, 16#63#, 16#c1#,
         16#8f#, 16#71#, 16#5f#, 16#80#, 16#2a#, 16#06#, 16#3c#,
         16#5a#, 16#31#, 16#b8#, 16#a1#, 16#1f#, 16#5c#, 16#5e#,
         16#e1#, 16#87#, 16#9e#, 16#c3#, 16#45#, 16#4e#, 16#5f#,
         16#3c#, 16#73#, 16#8d#, 16#2d#, 16#9d#, 16#20#, 16#13#,
         16#95#, 16#fa#, 16#a4#, 16#b6#, 16#1a#, 16#96#, 16#c8#];

      PRK : HKDF_SHA256.PRK_Type;
      OKM : Storage_Array (1 .. 42);
   begin
      Put_Line ("Test Case 3 (RFC 5869 A.3):");
      HKDF_SHA256.Extract (Empty, IKM, PRK);
      Check ("Extract", PRK, Expected_PRK);
      HKDF_SHA256.Expand (PRK, Empty, OKM);
      Check ("Expand", OKM, Expected_OKM);
   end Test_Case_3;

   --  ---------------------------------------------------------------
   --  Boundary tests — OKM lengths 1, 32, 33, and consistency
   --  Uses Test Case 1 PRK and info; OKM prefixes must match TC1.
   --  ---------------------------------------------------------------
   procedure Test_Boundary_OKM is
      PRK : constant HKDF_SHA256.PRK_Type :=
        [16#07#, 16#77#, 16#09#, 16#36#, 16#2c#, 16#2e#, 16#32#,
         16#df#, 16#0d#, 16#dc#, 16#3f#, 16#0d#, 16#c4#, 16#7b#,
         16#ba#, 16#63#, 16#90#, 16#b6#, 16#c7#, 16#3b#, 16#b5#,
         16#0f#, 16#9c#, 16#31#, 16#22#, 16#ec#, 16#84#, 16#4a#,
         16#d7#, 16#c2#, 16#b3#, 16#e5#];

      Info : constant Storage_Array (1 .. 10) :=
        [16#f0#, 16#f1#, 16#f2#, 16#f3#, 16#f4#, 16#f5#, 16#f6#,
         16#f7#, 16#f8#, 16#f9#];

      --  First 33 bytes of TC1 OKM (known from RFC vector)
      TC1_OKM_33 : constant Storage_Array (1 .. 33) :=
        [16#3c#, 16#b2#, 16#5f#, 16#25#, 16#fa#, 16#ac#, 16#d5#,
         16#7a#, 16#90#, 16#43#, 16#4f#, 16#64#, 16#d0#, 16#36#,
         16#2f#, 16#2a#, 16#2d#, 16#2d#, 16#0a#, 16#90#, 16#cf#,
         16#1a#, 16#5a#, 16#4c#, 16#5d#, 16#b0#, 16#2d#, 16#56#,
         16#ec#, 16#c4#, 16#c5#, 16#bf#, 16#34#];

      OKM_1  : Storage_Array (1 .. 1);
      OKM_32 : Storage_Array (1 .. 32);
      OKM_33 : Storage_Array (1 .. 33);
   begin
      Put_Line ("Boundary OKM lengths:");

      --  L = 1 (minimum)
      HKDF_SHA256.Expand (PRK, Info, OKM_1);
      Check ("Expand L=1", OKM_1, TC1_OKM_33 (1 .. 1));

      --  L = 32 (exactly one hash block)
      HKDF_SHA256.Expand (PRK, Info, OKM_32);
      Check ("Expand L=32", OKM_32, TC1_OKM_33 (1 .. 32));

      --  L = 33 (one block + 1 byte, crosses T(1)/T(2) boundary)
      HKDF_SHA256.Expand (PRK, Info, OKM_33);
      Check ("Expand L=33", OKM_33, TC1_OKM_33);
   end Test_Boundary_OKM;

   --  ---------------------------------------------------------------
   --  Max OKM length (L = 8160 = 255 * 32)
   --  ---------------------------------------------------------------
   --  Independent output from Python's hmac.digest, RFC 5869 section 2.3.
   procedure Test_Long_Info is
      --  Keep the test fixture off the caller's stack.
      type Info_Access is access Storage_Array;
      procedure Free is new Ada.Unchecked_Deallocation (Storage_Array, Info_Access);
      Info : Info_Access := new Storage_Array (17 .. 16 + 1024 * 1024);
      PRK  : constant HKDF_SHA256.PRK_Type := [others => 0];
      OKM  : Storage_Array (9 .. 41);
      Want : constant Storage_Array (1 .. 33) :=
        [16#D2#, 16#F9#, 16#E8#, 16#64#, 16#8F#, 16#90#, 16#6A#, 16#DC#,
         16#7C#, 16#57#, 16#FE#, 16#57#, 16#47#, 16#AB#, 16#DE#, 16#37#,
         16#FD#, 16#C0#, 16#4D#, 16#96#, 16#4A#, 16#6F#, 16#ED#, 16#F6#,
         16#4A#, 16#DF#, 16#FE#, 16#82#, 16#CA#, 16#BB#, 16#30#, 16#F6#,
         16#0B#];
   begin
      for B of Info.all loop
         B := 16#A5#;
      end loop;
      HKDF_SHA256.Expand (PRK, Info.all, OKM);
      Free (Info);
      Check ("Expand with 1 MiB context and two output blocks", OKM, Want);
   end Test_Long_Info;

   procedure Test_Max_OKM is
      PRK : constant HKDF_SHA256.PRK_Type :=
        [16#07#, 16#77#, 16#09#, 16#36#, 16#2c#, 16#2e#, 16#32#,
         16#df#, 16#0d#, 16#dc#, 16#3f#, 16#0d#, 16#c4#, 16#7b#,
         16#ba#, 16#63#, 16#90#, 16#b6#, 16#c7#, 16#3b#, 16#b5#,
         16#0f#, 16#9c#, 16#31#, 16#22#, 16#ec#, 16#84#, 16#4a#,
         16#d7#, 16#c2#, 16#b3#, 16#e5#];

      Info : constant Storage_Array (1 .. 10) :=
        [16#f0#, 16#f1#, 16#f2#, 16#f3#, 16#f4#, 16#f5#, 16#f6#,
         16#f7#, 16#f8#, 16#f9#];

      OKM : Storage_Array (1 .. 8160);
   begin
      Put_Line ("Max OKM length (L=8160):");
      HKDF_SHA256.Expand (PRK, Info, OKM);
      --  Verify first byte matches TC1 (prefix consistency)
      if OKM (1) = 16#3c# then
         Put_Line ("  PASS: Expand L=8160 (prefix consistent, no crash)");
         Pass_Count := Pass_Count + 1;
      else
         Put_Line ("  FAIL: Expand L=8160 prefix mismatch");
         Fail_Count := Fail_Count + 1;
      end if;
   end Test_Max_OKM;

   --  ---------------------------------------------------------------
   --  Non-empty salt with empty info
   --  ---------------------------------------------------------------
   procedure Test_Salt_No_Info is
      IKM : constant Storage_Array (1 .. 22) :=
        [16#0b#, 16#0b#, 16#0b#, 16#0b#, 16#0b#, 16#0b#, 16#0b#,
         16#0b#, 16#0b#, 16#0b#, 16#0b#, 16#0b#, 16#0b#, 16#0b#,
         16#0b#, 16#0b#, 16#0b#, 16#0b#, 16#0b#, 16#0b#, 16#0b#,
         16#0b#];

      Salt : constant Storage_Array (1 .. 13) :=
        [16#00#, 16#01#, 16#02#, 16#03#, 16#04#, 16#05#, 16#06#,
         16#07#, 16#08#, 16#09#, 16#0a#, 16#0b#, 16#0c#];

      Empty : constant Storage_Array (1 .. 0) :=
        [others => 0];

      PRK : HKDF_SHA256.PRK_Type;
      OKM : Storage_Array (1 .. 32);
   begin
      Put_Line ("Non-empty salt, empty info:");
      --  Extract is the same as TC1; verify PRK matches
      HKDF_SHA256.Extract (Salt, IKM, PRK);
      Check ("Extract (salt, no info)",
             PRK,
             [16#07#, 16#77#, 16#09#, 16#36#, 16#2c#, 16#2e#, 16#32#,
              16#df#, 16#0d#, 16#dc#, 16#3f#, 16#0d#, 16#c4#, 16#7b#,
              16#ba#, 16#63#, 16#90#, 16#b6#, 16#c7#, 16#3b#, 16#b5#,
              16#0f#, 16#9c#, 16#31#, 16#22#, 16#ec#, 16#84#, 16#4a#,
              16#d7#, 16#c2#, 16#b3#, 16#e5#]);
      --  Expand with empty info should succeed
      HKDF_SHA256.Expand (PRK, Empty, OKM);
      --  Result must differ from TC1 OKM (different info)
      if OKM /= [16#3c#, 16#b2#, 16#5f#, 16#25#, 16#fa#, 16#ac#, 16#d5#,
                 16#7a#, 16#90#, 16#43#, 16#4f#, 16#64#, 16#d0#, 16#36#,
                 16#2f#, 16#2a#, 16#2d#, 16#2d#, 16#0a#, 16#90#, 16#cf#,
                 16#1a#, 16#5a#, 16#4c#, 16#5d#, 16#b0#, 16#2d#, 16#56#,
                 16#ec#, 16#c4#, 16#c5#, 16#bf#]
      then
         Put_Line ("  PASS: Expand (empty info) differs from TC1");
         Pass_Count := Pass_Count + 1;
      else
         Put_Line ("  FAIL: Expand (empty info) unexpectedly matches TC1");
         Fail_Count := Fail_Count + 1;
      end if;
   end Test_Salt_No_Info;

   --  ---------------------------------------------------------------
   --  Generic HKDF instantiation smoke test
   --  ---------------------------------------------------------------
   procedure Test_Generic is
      --  Adapter: the generic formal expects a Storage_Array out parameter,
      --  but HMAC_SHA256.Compute (>=0.2.0) writes a distinct HMAC_Digest.
      procedure HMAC_Adapter
        (Key     : Storage_Array;
         Message : Storage_Array;
         Digest  : out Storage_Array)
      is
         D : HMAC_SHA256.HMAC_Digest;
      begin
         HMAC_SHA256.Compute (Key, Message, D);
         Digest := Storage_Array (D);
      end HMAC_Adapter;

      package My_HKDF is new HKDF
        (Hash_Length  => 32,
         HMAC_Compute => HMAC_Adapter);

      IKM : constant Storage_Array (1 .. 22) :=
        [16#0b#, 16#0b#, 16#0b#, 16#0b#, 16#0b#, 16#0b#, 16#0b#,
         16#0b#, 16#0b#, 16#0b#, 16#0b#, 16#0b#, 16#0b#, 16#0b#,
         16#0b#, 16#0b#, 16#0b#, 16#0b#, 16#0b#, 16#0b#, 16#0b#,
         16#0b#];

      Salt : constant Storage_Array (1 .. 13) :=
        [16#00#, 16#01#, 16#02#, 16#03#, 16#04#, 16#05#, 16#06#,
         16#07#, 16#08#, 16#09#, 16#0a#, 16#0b#, 16#0c#];

      Info : constant Storage_Array (1 .. 10) :=
        [16#f0#, 16#f1#, 16#f2#, 16#f3#, 16#f4#, 16#f5#, 16#f6#,
         16#f7#, 16#f8#, 16#f9#];

      Expected_PRK : constant Storage_Array (1 .. 32) :=
        [16#07#, 16#77#, 16#09#, 16#36#, 16#2c#, 16#2e#, 16#32#,
         16#df#, 16#0d#, 16#dc#, 16#3f#, 16#0d#, 16#c4#, 16#7b#,
         16#ba#, 16#63#, 16#90#, 16#b6#, 16#c7#, 16#3b#, 16#b5#,
         16#0f#, 16#9c#, 16#31#, 16#22#, 16#ec#, 16#84#, 16#4a#,
         16#d7#, 16#c2#, 16#b3#, 16#e5#];

      Expected_OKM : constant Storage_Array (1 .. 42) :=
        [16#3c#, 16#b2#, 16#5f#, 16#25#, 16#fa#, 16#ac#, 16#d5#,
         16#7a#, 16#90#, 16#43#, 16#4f#, 16#64#, 16#d0#, 16#36#,
         16#2f#, 16#2a#, 16#2d#, 16#2d#, 16#0a#, 16#90#, 16#cf#,
         16#1a#, 16#5a#, 16#4c#, 16#5d#, 16#b0#, 16#2d#, 16#56#,
         16#ec#, 16#c4#, 16#c5#, 16#bf#, 16#34#, 16#00#, 16#72#,
         16#08#, 16#d5#, 16#b8#, 16#87#, 16#18#, 16#58#, 16#65#];

      PRK : My_HKDF.PRK_Type;
      OKM : Storage_Array (1 .. 42);
   begin
      Put_Line ("Generic HKDF instantiation (TC1):");
      My_HKDF.Extract (Salt, IKM, PRK);
      Check ("Generic Extract", PRK, Expected_PRK);
      My_HKDF.Expand (PRK, Info, OKM);
      Check ("Generic Expand", OKM, Expected_OKM);
   end Test_Generic;

begin
   Put_Line ("=== HKDF-SHA-256 Test Vectors (RFC 5869) ===");
   New_Line;
   Test_Case_1;
   New_Line;
   Test_Case_2;
   New_Line;
   Test_Case_3;
   New_Line;

   Put_Line ("=== Boundary & Structural Tests ===");
   New_Line;
   Test_Boundary_OKM;
   New_Line;
   Test_Long_Info;
   Test_Max_OKM;
   New_Line;
   Test_Salt_No_Info;
   New_Line;
   Test_Generic;
   New_Line;

   Put_Line ("=== Results: "
     & Natural'Image (Pass_Count) & " passed,"
     & Natural'Image (Fail_Count) & " failed ===");

   if Fail_Count > 0 then
      Ada.Command_Line.Set_Exit_Status (Ada.Command_Line.Failure);
   end if;
end Test_HKDF;
