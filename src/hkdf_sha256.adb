with HMAC_SHA256;

package body HKDF_SHA256 is

   pragma SPARK_Mode;

   procedure Extract (Salt : Ada.Streams.Stream_Element_Array;
                      IKM  : Ada.Streams.Stream_Element_Array;
                      PRK  : out PRK_Type)
   is
      use Ada.Streams;
   begin
      if Salt'Length = 0 then
         declare
            Zero_Salt : constant Stream_Element_Array (1 .. Hash_Len) :=
              [others => 0];
         begin
            HMAC_SHA256.Compute (Zero_Salt, IKM, PRK);
         end;
      else
         HMAC_SHA256.Compute (Salt, IKM, PRK);
      end if;
   end Extract;

   procedure Expand (PRK  : PRK_Type;
                     Info : Ada.Streams.Stream_Element_Array;
                     OKM  : out Ada.Streams.Stream_Element_Array)
   is
      use Ada.Streams;

      N : constant Natural :=
        Natural ((OKM'Length + Hash_Len - 1) / Hash_Len);

      T_Prev : Stream_Element_Array (1 .. Hash_Len) := [others => 0];
      T_Curr : Stream_Element_Array (1 .. Hash_Len);
      Offset : Stream_Element_Offset := OKM'First;

      --  Reusable message buffer: T_prev(32) || info || counter(1).
      --  For I=1 only info || counter is used (starting at Hash_Len+1).
      Msg : Stream_Element_Array
        (1 .. Hash_Len + Info'Length + 1) := [others => 0];
   begin
      OKM := [others => 0];

      for I in 1 .. N loop
         pragma Loop_Invariant (Offset >= OKM'First);
         pragma Loop_Invariant
           (Offset = OKM'First
              + Stream_Element_Offset (I - 1) * Hash_Len);
         pragma Loop_Invariant (Offset <= OKM'Last);
         pragma Loop_Invariant (I <= 255);

         --  Build message: [T_prev ||] info || counter
         Msg (Hash_Len + 1 .. Hash_Len + Info'Length) := Info;
         Msg (Msg'Last) := Stream_Element (I);

         if I = 1 then
            --  T(1) = HMAC(PRK, info || counter)
            Msg (1 .. Hash_Len) := [others => 0];
            HMAC_SHA256.Compute
              (PRK,
               Msg (Hash_Len + 1 .. Msg'Last),
               T_Curr);
         else
            --  T(i) = HMAC(PRK, T(i-1) || info || counter)
            Msg (1 .. Hash_Len) := T_Prev;
            HMAC_SHA256.Compute (PRK, Msg, T_Curr);
         end if;

         --  Copy relevant bytes to OKM
         declare
            Remaining : constant Stream_Element_Offset :=
              OKM'Last - Offset + 1;
            Copy_Len  : constant Stream_Element_Offset :=
              Stream_Element_Offset'Min (Hash_Len, Remaining);
         begin
            OKM (Offset .. Offset + Copy_Len - 1) :=
              T_Curr (1 .. Copy_Len);
            Offset := Offset + Copy_Len;
         end;

         T_Prev := T_Curr;
      end loop;

      --  Scrub intermediate key material from the stack.
      --  pragma Inspection_Point prevents dead-store elimination.
      pragma Warnings (Off, "unused assignment");
      T_Prev := [others => 0];
      pragma Inspection_Point (T_Prev);
      T_Curr := [others => 0];
      pragma Inspection_Point (T_Curr);
      Msg := [others => 0];
      pragma Inspection_Point (Msg);
      pragma Warnings (On, "unused assignment");
   end Expand;

end HKDF_SHA256;
