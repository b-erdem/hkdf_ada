package body HKDF is

   procedure Extract (Salt : Ada.Streams.Stream_Element_Array;
                      IKM  : Ada.Streams.Stream_Element_Array;
                      PRK  : out PRK_Type)
   is
      use Ada.Streams;
   begin
      if Salt'Length = 0 then
         declare
            Zero_Salt : constant Stream_Element_Array (1 .. Hash_Length) :=
              [others => 0];
         begin
            HMAC_Compute (Zero_Salt, IKM, PRK);
         end;
      else
         HMAC_Compute (Salt, IKM, PRK);
      end if;
   end Extract;

   procedure Expand (PRK  : PRK_Type;
                     Info : Ada.Streams.Stream_Element_Array;
                     OKM  : out Ada.Streams.Stream_Element_Array)
   is
      use Ada.Streams;

      N : constant Natural :=
        Natural ((OKM'Length + Hash_Length - 1) / Hash_Length);

      T_Prev : Stream_Element_Array (1 .. Hash_Length) := [others => 0];
      T_Curr : Stream_Element_Array (1 .. Hash_Length);
      Offset : Stream_Element_Offset := OKM'First;
   begin
      OKM := [others => 0];

      for I in 1 .. N loop
         declare
            Counter : constant Stream_Element := Stream_Element (I);
         begin
            if I = 1 then
               declare
                  Msg : Stream_Element_Array
                    (1 .. Info'Length + 1) := [others => 0];
               begin
                  Msg (1 .. Info'Length) := Info;
                  Msg (Msg'Last) := Counter;
                  HMAC_Compute (PRK, Msg, T_Curr);
               end;
            else
               declare
                  Msg : Stream_Element_Array
                    (1 .. Hash_Length + Info'Length + 1) := [others => 0];
               begin
                  Msg (1 .. Hash_Length) := T_Prev;
                  Msg (Hash_Length + 1 .. Hash_Length + Info'Length) := Info;
                  Msg (Msg'Last) := Counter;
                  HMAC_Compute (PRK, Msg, T_Curr);
               end;
            end if;
         end;

         declare
            Remaining : constant Stream_Element_Offset :=
              OKM'Last - Offset + 1;
            Copy_Len  : constant Stream_Element_Offset :=
              Stream_Element_Offset'Min (Hash_Length, Remaining);
         begin
            OKM (Offset .. Offset + Copy_Len - 1) :=
              T_Curr (1 .. Copy_Len);
            Offset := Offset + Copy_Len;
         end;

         T_Prev := T_Curr;
      end loop;
   end Expand;

end HKDF;
